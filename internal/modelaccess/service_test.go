package modelaccess

import (
	"context"
	"errors"
	"testing"
)

type fakeStore struct {
	policies []Policy

	listErr   error
	deleteErr error
}

func (s *fakeStore) ListPolicies(context.Context) ([]Policy, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return append([]Policy(nil), s.policies...), nil
}

func (s *fakeStore) UpsertPolicies(_ context.Context, policies []Policy) error {
	for _, item := range policies {
		normalized, err := NormalizePolicy(item)
		if err != nil {
			return err
		}
		replaced := false
		for i, existing := range s.policies {
			if existing.Scope == normalized.Scope && existing.Subject == normalized.Subject {
				s.policies[i] = normalized
				replaced = true
				break
			}
		}
		if !replaced {
			s.policies = append(s.policies, normalized)
		}
	}
	return nil
}

func (s *fakeStore) DeletePolicy(_ context.Context, scope Scope, subject string) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}
	for i, existing := range s.policies {
		if existing.Scope == scope && existing.Subject == subject {
			s.policies = append(s.policies[:i], s.policies[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

func (s *fakeStore) ReplaceConfigPolicies(ctx context.Context, policies []Policy) error {
	kept := make([]Policy, 0, len(s.policies))
	for _, existing := range s.policies {
		if existing.Source != SourceConfig {
			kept = append(kept, existing)
		}
	}
	s.policies = kept
	for i := range policies {
		policies[i].Source = SourceConfig
	}
	return s.UpsertPolicies(ctx, policies)
}

func (s *fakeStore) Close() error {
	return nil
}

func newTestService(t *testing.T, store *fakeStore) *Service {
	t.Helper()
	service, err := NewService(context.Background(), store)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	return service
}

func TestServiceCheck(t *testing.T) {
	policies := []Policy{
		{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"bedrock/us.anthropic.claude-haiku-4-5-20251001-v1:0"}},
		{Scope: ScopeUserPath, Subject: "/teams/alpha/special", AllowedModels: []string{"gpt-4o"}},
		{Scope: ScopeLabel, Subject: "batch-workers", AllowedModels: []string{"gpt-4o-mini"}},
	}

	tests := []struct {
		name     string
		subjects Subjects
		wantDeny bool
	}{
		{
			name:     "no applicable policy admits any model",
			subjects: Subjects{UserPath: "/teams/beta", Provider: "openai", Model: "openai/gpt-4o"},
		},
		{
			name: "allowed model admits",
			subjects: Subjects{
				UserPath: "/teams/alpha",
				Provider: "bedrock",
				Model:    "bedrock/us.anthropic.claude-haiku-4-5-20251001-v1:0",
			},
		},
		{
			name:     "subtree inherits the parent policy",
			subjects: Subjects{UserPath: "/teams/alpha/service", Provider: "openai", Model: "openai/gpt-4o"},
			wantDeny: true,
		},
		{
			name:     "union of applicable policies admits either allow list",
			subjects: Subjects{UserPath: "/teams/alpha/special", Provider: "openai", Model: "openai/gpt-4o"},
		},
		{
			name: "union via label admits a model the path policy alone would deny",
			subjects: Subjects{
				UserPath: "/teams/alpha",
				Labels:   []string{"batch-workers"},
				Provider: "openai",
				Model:    "openai/gpt-4o-mini",
			},
		},
		{
			name:     "model outside every applicable allow list is denied",
			subjects: Subjects{UserPath: "/teams/alpha", Provider: "openai", Model: "openai/gpt-4o-mini"},
			wantDeny: true,
		},
		{
			name:     "label policy denies an unlisted model",
			subjects: Subjects{UserPath: "/teams/beta", Labels: []string{"batch-workers"}, Provider: "openai", Model: "openai/gpt-4o"},
			wantDeny: true,
		},
		{
			name:     "unknown route stays unrestricted",
			subjects: Subjects{UserPath: "/teams/alpha"},
		},
	}

	service := newTestService(t, &fakeStore{policies: policies})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := service.Check(tt.subjects)
			if !tt.wantDeny {
				if err != nil {
					t.Fatalf("Check(%+v) = %v, want admit", tt.subjects, err)
				}
				return
			}
			var denied *DeniedError
			if !errors.As(err, &denied) {
				t.Fatalf("Check(%+v) = %v, want DeniedError", tt.subjects, err)
			}
			if denied.Model != tt.subjects.Model {
				t.Fatalf("denied model = %q, want %q", denied.Model, tt.subjects.Model)
			}
			if len(denied.Policies) == 0 {
				t.Fatal("denied error names no policies")
			}
		})
	}
}

func TestServiceCheckNormalizesUserPath(t *testing.T) {
	service := newTestService(t, &fakeStore{policies: []Policy{
		{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}},
	}})
	// An unbound user path falls back to the root, which the policy does not
	// cover, so the request stays unrestricted.
	if err := service.Check(Subjects{Provider: "openai", Model: "openai/gpt-4o-mini"}); err != nil {
		t.Fatalf("Check() = %v, want admit for the uncovered root", err)
	}
}

func TestServiceMutationsRefreshTheSnapshot(t *testing.T) {
	store := &fakeStore{}
	service := newTestService(t, store)
	ctx := context.Background()
	subjects := Subjects{UserPath: "/teams/alpha", Provider: "openai", Model: "openai/gpt-4o-mini"}

	if err := service.UpsertPolicies(ctx, []Policy{
		{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}},
	}); err != nil {
		t.Fatalf("UpsertPolicies() failed: %v", err)
	}
	if err := service.Check(subjects); err == nil {
		t.Fatal("Check() admitted a model the upserted policy denies")
	}

	if err := service.DeletePolicy(ctx, ScopeUserPath, "/teams/alpha"); err != nil {
		t.Fatalf("DeletePolicy() failed: %v", err)
	}
	if err := service.Check(subjects); err != nil {
		t.Fatalf("Check() = %v, want admit after the policy was deleted", err)
	}
}

func TestServiceReplaceConfigPolicies(t *testing.T) {
	store := &fakeStore{policies: []Policy{
		{Scope: ScopeUserPath, Subject: "/teams/manual", AllowedModels: []string{"gpt-4o"}, Source: SourceManual},
		{Scope: ScopeUserPath, Subject: "/teams/stale", AllowedModels: []string{"gpt-4o"}, Source: SourceConfig},
	}}
	service := newTestService(t, store)

	if err := service.ReplaceConfigPolicies(context.Background(), []Policy{
		{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}},
	}); err != nil {
		t.Fatalf("ReplaceConfigPolicies() failed: %v", err)
	}

	policies := service.Policies()
	if len(policies) != 2 {
		t.Fatalf("policies = %+v, want the manual policy and the new config policy", policies)
	}
	for _, policy := range policies {
		if policy.Subject == "/teams/stale" {
			t.Fatalf("stale config policy survived replacement: %+v", policies)
		}
	}
}

func TestServiceUnavailable(t *testing.T) {
	var service *Service
	if err := service.Check(Subjects{Model: "gpt-4o"}); err != nil {
		t.Fatalf("nil service Check() = %v, want admit", err)
	}
	if err := service.Refresh(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil service Refresh() = %v, want ErrUnavailable", err)
	}
	if err := service.UpsertPolicies(context.Background(), nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("nil service UpsertPolicies() = %v, want ErrUnavailable", err)
	}
}
