package modelaccess

import (
	"context"
	"errors"
	"slices"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/enterpilot/gomodel/internal/storage/sqlx"
	"github.com/enterpilot/gomodel/internal/storage/sqlx/sqlxtest"
)

func runSQLStoreTest(t *testing.T, body func(t *testing.T, store *SQLStore)) {
	t.Helper()
	sqlxtest.Run(t, func(t *testing.T, db sqlx.DB) {
		store, err := NewSQLStore(context.Background(), db)
		if err != nil {
			t.Fatalf("NewSQLStore: %v", err)
		}
		body(t, store)
	})
}

func TestSQLStoreRoundTripsPolicies(t *testing.T) {
	runSQLStoreTest(t, func(t *testing.T, store *SQLStore) {
		ctx := context.Background()
		if err := store.UpsertPolicies(ctx, []Policy{
			{
				Scope:         ScopeUserPath,
				Subject:       "/teams/alpha",
				AllowedModels: []string{"bedrock/us.anthropic.claude-haiku-4-5-20251001-v1:0", "gpt-4o"},
				Source:        SourceManual,
			},
			{Scope: ScopeLabel, Subject: "batch-workers", AllowedModels: []string{"gpt-4o-mini"}, Source: SourceManual},
		}); err != nil {
			t.Fatalf("UpsertPolicies() failed: %v", err)
		}

		policies, err := store.ListPolicies(ctx)
		if err != nil {
			t.Fatalf("ListPolicies() failed: %v", err)
		}
		if len(policies) != 2 {
			t.Fatalf("policies = %+v, want two", policies)
		}
		// Listing orders by scope then subject, so the label policy comes first.
		if policies[0].Scope != ScopeLabel || policies[0].Subject != "batch-workers" {
			t.Fatalf("first policy = %+v, want the label policy", policies[0])
		}
		userPath := policies[1]
		if userPath.Subject != "/teams/alpha" || userPath.Source != SourceManual {
			t.Fatalf("user path policy = %+v", userPath)
		}
		want := []string{"bedrock/us.anthropic.claude-haiku-4-5-20251001-v1:0", "gpt-4o"}
		if !slices.Equal(userPath.AllowedModels, want) {
			t.Fatalf("allowed models = %v, want %v", userPath.AllowedModels, want)
		}
		if userPath.CreatedAt.IsZero() || userPath.UpdatedAt.IsZero() {
			t.Fatalf("timestamps not persisted: %+v", userPath)
		}
	})
}

func TestSQLStoreUpsertReplacesAllowList(t *testing.T) {
	runSQLStoreTest(t, func(t *testing.T, store *SQLStore) {
		ctx := context.Background()
		if err := store.UpsertPolicies(ctx, []Policy{
			{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}, Source: SourceManual},
		}); err != nil {
			t.Fatalf("first UpsertPolicies() failed: %v", err)
		}
		if err := store.UpsertPolicies(ctx, []Policy{
			{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o-mini"}, Source: SourceManual},
		}); err != nil {
			t.Fatalf("second UpsertPolicies() failed: %v", err)
		}

		policies, err := store.ListPolicies(ctx)
		if err != nil {
			t.Fatalf("ListPolicies() failed: %v", err)
		}
		if len(policies) != 1 || !slices.Equal(policies[0].AllowedModels, []string{"gpt-4o-mini"}) {
			t.Fatalf("policies = %+v, want one policy allowing gpt-4o-mini only", policies)
		}
	})
}

func TestSQLStoreDeletePolicy(t *testing.T) {
	runSQLStoreTest(t, func(t *testing.T, store *SQLStore) {
		ctx := context.Background()
		if err := store.UpsertPolicies(ctx, []Policy{
			{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}, Source: SourceManual},
			{Scope: ScopeLabel, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}, Source: SourceManual},
		}); err != nil {
			t.Fatalf("UpsertPolicies() failed: %v", err)
		}

		// A user path and a label can spell the same subject; deleting one must
		// leave the other in place.
		if err := store.DeletePolicy(ctx, ScopeLabel, "/teams/alpha"); err != nil {
			t.Fatalf("DeletePolicy() failed: %v", err)
		}
		policies, err := store.ListPolicies(ctx)
		if err != nil {
			t.Fatalf("ListPolicies() failed: %v", err)
		}
		if len(policies) != 1 || policies[0].Scope != ScopeUserPath {
			t.Fatalf("policies after delete = %+v, want only the user-path policy", policies)
		}

		if err := store.DeletePolicy(ctx, ScopeLabel, "/teams/alpha"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("second delete = %v, want ErrNotFound", err)
		}
	})
}

func TestSQLStoreReplaceConfigPoliciesRemovesStaleConfigRowsOnly(t *testing.T) {
	runSQLStoreTest(t, func(t *testing.T, store *SQLStore) {
		ctx := context.Background()
		if err := store.UpsertPolicies(ctx, []Policy{
			{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}, Source: SourceConfig},
			{Scope: ScopeUserPath, Subject: "/teams/stale", AllowedModels: []string{"gpt-4o"}, Source: SourceConfig},
			{Scope: ScopeUserPath, Subject: "/teams/manual", AllowedModels: []string{"gpt-4o"}, Source: SourceManual},
		}); err != nil {
			t.Fatalf("UpsertPolicies() failed: %v", err)
		}

		if err := store.ReplaceConfigPolicies(ctx, []Policy{
			{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o-mini"}},
		}); err != nil {
			t.Fatalf("ReplaceConfigPolicies() failed: %v", err)
		}

		policies, err := store.ListPolicies(ctx)
		if err != nil {
			t.Fatalf("ListPolicies() failed: %v", err)
		}
		if len(policies) != 2 {
			t.Fatalf("policies = %+v, want the re-seeded config policy and the manual one", policies)
		}
		for _, policy := range policies {
			switch policy.Subject {
			case "/teams/alpha":
				if !slices.Equal(policy.AllowedModels, []string{"gpt-4o-mini"}) || policy.Source != SourceConfig {
					t.Fatalf("re-seeded policy = %+v", policy)
				}
			case "/teams/manual":
				if policy.Source != SourceManual {
					t.Fatalf("manual policy = %+v", policy)
				}
			default:
				t.Fatalf("unexpected policy survived replacement: %+v", policy)
			}
		}
	})
}

func TestSQLStoreConfigReseedPreservesManualEdits(t *testing.T) {
	runSQLStoreTest(t, func(t *testing.T, store *SQLStore) {
		ctx := context.Background()
		// Seeded from config, then edited through the admin API.
		if err := store.ReplaceConfigPolicies(ctx, []Policy{
			{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}},
		}); err != nil {
			t.Fatalf("initial ReplaceConfigPolicies() failed: %v", err)
		}
		if err := store.UpsertPolicies(ctx, []Policy{
			{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o-mini"}, Source: SourceManual},
		}); err != nil {
			t.Fatalf("manual UpsertPolicies() failed: %v", err)
		}

		// The next config re-seed must not clobber the manual edit.
		if err := store.ReplaceConfigPolicies(ctx, []Policy{
			{Scope: ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}},
		}); err != nil {
			t.Fatalf("second ReplaceConfigPolicies() failed: %v", err)
		}

		policies, err := store.ListPolicies(ctx)
		if err != nil {
			t.Fatalf("ListPolicies() failed: %v", err)
		}
		if len(policies) != 1 {
			t.Fatalf("policies = %+v, want one", policies)
		}
		if policies[0].Source != SourceManual || !slices.Equal(policies[0].AllowedModels, []string{"gpt-4o-mini"}) {
			t.Fatalf("policy after re-seed = %+v, want the manual edit preserved", policies[0])
		}
	})
}
