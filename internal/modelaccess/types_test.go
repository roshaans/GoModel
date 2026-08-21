package modelaccess

import (
	"strings"
	"testing"
)

func TestPolicyAppliesTo(t *testing.T) {
	tests := []struct {
		name     string
		policy   Policy
		subjects Subjects
		want     bool
	}{
		{
			name:     "user path exact match",
			policy:   Policy{Scope: ScopeUserPath, Subject: "/teams/alpha"},
			subjects: Subjects{UserPath: "/teams/alpha"},
			want:     true,
		},
		{
			name:     "user path covers descendants",
			policy:   Policy{Scope: ScopeUserPath, Subject: "/teams/alpha"},
			subjects: Subjects{UserPath: "/teams/alpha/service"},
			want:     true,
		},
		{
			name:     "user path does not cover siblings",
			policy:   Policy{Scope: ScopeUserPath, Subject: "/teams/alpha"},
			subjects: Subjects{UserPath: "/teams/beta"},
			want:     false,
		},
		{
			name:     "user path prefix is not a subtree",
			policy:   Policy{Scope: ScopeUserPath, Subject: "/teams/alpha"},
			subjects: Subjects{UserPath: "/teams/alphabet"},
			want:     false,
		},
		{
			name:     "root path covers everything",
			policy:   Policy{Scope: ScopeUserPath, Subject: "/"},
			subjects: Subjects{UserPath: "/teams/alpha"},
			want:     true,
		},
		{
			name:     "label matches verbatim",
			policy:   Policy{Scope: ScopeLabel, Subject: "batch-workers"},
			subjects: Subjects{Labels: []string{"prod", "batch-workers"}},
			want:     true,
		},
		{
			name:     "label is case sensitive",
			policy:   Policy{Scope: ScopeLabel, Subject: "batch-workers"},
			subjects: Subjects{Labels: []string{"Batch-Workers"}},
			want:     false,
		},
		{
			name:     "label does not match user path",
			policy:   Policy{Scope: ScopeLabel, Subject: "/teams/alpha"},
			subjects: Subjects{UserPath: "/teams/alpha"},
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.policy.appliesTo(tt.subjects); got != tt.want {
				t.Fatalf("appliesTo(%+v) = %v, want %v", tt.subjects, got, tt.want)
			}
		})
	}
}

func TestPolicyAllows(t *testing.T) {
	tests := []struct {
		name     string
		allowed  []string
		provider string
		model    string
		want     bool
	}{
		{
			name:     "provider qualified entry matches qualified model",
			allowed:  []string{"bedrock/us.anthropic.claude-haiku-4-5-20251001-v1:0"},
			provider: "bedrock",
			model:    "bedrock/us.anthropic.claude-haiku-4-5-20251001-v1:0",
			want:     true,
		},
		{
			name:     "provider qualified entry matches bare model",
			allowed:  []string{"bedrock/us.anthropic.claude-haiku-4-5-20251001-v1:0"},
			provider: "bedrock",
			model:    "us.anthropic.claude-haiku-4-5-20251001-v1:0",
			want:     true,
		},
		{
			name:     "bare entry matches qualified model",
			allowed:  []string{"gpt-4o"},
			provider: "openai",
			model:    "openai/gpt-4o",
			want:     true,
		},
		{
			name:     "bare entry matches bare model",
			allowed:  []string{"gpt-4o"},
			provider: "openai",
			model:    "gpt-4o",
			want:     true,
		},
		{
			name:     "matching is case insensitive",
			allowed:  []string{"gpt-4o"},
			provider: "openai",
			model:    "openai/GPT-4o",
			want:     true,
		},
		{
			name:     "other model is rejected",
			allowed:  []string{"gpt-4o"},
			provider: "openai",
			model:    "openai/gpt-4o-mini",
			want:     false,
		},
		{
			name:     "qualified entry does not match other provider",
			allowed:  []string{"openai/gpt-4o"},
			provider: "azure",
			model:    "azure/gpt-4o",
			want:     false,
		},
		{
			name:     "empty model never matches",
			allowed:  []string{"gpt-4o"},
			provider: "openai",
			model:    "",
			want:     false,
		},
		{
			name:     "any entry of the list suffices",
			allowed:  []string{"gpt-4o-mini", "gpt-4o"},
			provider: "openai",
			model:    "openai/gpt-4o",
			want:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policy := Policy{Scope: ScopeUserPath, Subject: "/", AllowedModels: tt.allowed}
			if got := policy.Allows(tt.provider, tt.model); got != tt.want {
				t.Fatalf("Allows(%q, %q) = %v, want %v", tt.provider, tt.model, got, tt.want)
			}
		})
	}
}

func TestNormalizePolicy(t *testing.T) {
	tests := []struct {
		name        string
		policy      Policy
		wantErr     bool
		wantSubject string
		wantModels  []string
	}{
		{
			name:        "empty scope defaults to user_path",
			policy:      Policy{Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}},
			wantSubject: "/teams/alpha",
			wantModels:  []string{"gpt-4o"},
		},
		{
			name:        "allowed models are lowercased and deduplicated",
			policy:      Policy{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"OpenAI/GPT-4o", "openai/gpt-4o", " gpt-4o-mini "}},
			wantSubject: "/teams/alpha",
			wantModels:  []string{"openai/gpt-4o", "gpt-4o-mini"},
		},
		{
			name:        "label subject keeps its case",
			policy:      Policy{Scope: ScopeLabel, Subject: "Batch-Workers", AllowedModels: []string{"gpt-4o"}},
			wantSubject: "Batch-Workers",
			wantModels:  []string{"gpt-4o"},
		},
		{
			name:    "unknown scope is rejected",
			policy:  Policy{Scope: "provider", Subject: "openai", AllowedModels: []string{"gpt-4o"}},
			wantErr: true,
		},
		{
			name:    "empty allow list is rejected",
			policy:  Policy{Scope: ScopeUserPath, Subject: "/teams/alpha"},
			wantErr: true,
		},
		{
			name:    "blank allow list entry is rejected",
			policy:  Policy{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"  "}},
			wantErr: true,
		},
		{
			name:    "entry with leading slash is rejected",
			policy:  Policy{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"/gpt-4o"}},
			wantErr: true,
		},
		{
			name:    "empty label subject is rejected",
			policy:  Policy{Scope: ScopeLabel, Subject: " ", AllowedModels: []string{"gpt-4o"}},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizePolicy(tt.policy)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("NormalizePolicy(%+v) succeeded, want error", tt.policy)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizePolicy(%+v) failed: %v", tt.policy, err)
			}
			if got.Subject != tt.wantSubject {
				t.Fatalf("subject = %q, want %q", got.Subject, tt.wantSubject)
			}
			if len(got.AllowedModels) != len(tt.wantModels) {
				t.Fatalf("allowed models = %v, want %v", got.AllowedModels, tt.wantModels)
			}
			for i, model := range tt.wantModels {
				if got.AllowedModels[i] != model {
					t.Fatalf("allowed models = %v, want %v", got.AllowedModels, tt.wantModels)
				}
			}
			if got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
				t.Fatalf("timestamps not stamped: %+v", got)
			}
		})
	}
}

func TestDeniedErrorNamesSubjectsAndModel(t *testing.T) {
	err := &DeniedError{
		Model: "openai/gpt-4o",
		Policies: []Policy{
			{Scope: ScopeUserPath, Subject: "/teams/alpha"},
			{Scope: ScopeLabel, Subject: "batch-workers"},
		},
	}
	message := err.Error()
	for _, want := range []string{"/teams/alpha", "label batch-workers", "openai/gpt-4o"} {
		if !strings.Contains(message, want) {
			t.Fatalf("message %q does not name %q", message, want)
		}
	}
}
