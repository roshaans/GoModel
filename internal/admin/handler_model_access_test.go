package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/labstack/echo/v5"

	"github.com/enterpilot/gomodel/internal/modelaccess"
)

type adminModelAccessStore struct {
	policies []modelaccess.Policy

	deleteErr error
}

func (s *adminModelAccessStore) ListPolicies(context.Context) ([]modelaccess.Policy, error) {
	return append([]modelaccess.Policy(nil), s.policies...), nil
}

func (s *adminModelAccessStore) UpsertPolicies(_ context.Context, policies []modelaccess.Policy) error {
	for _, item := range policies {
		normalized, err := modelaccess.NormalizePolicy(item)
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

func (s *adminModelAccessStore) DeletePolicy(_ context.Context, scope modelaccess.Scope, subject string) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}
	for i, existing := range s.policies {
		if existing.Scope == scope && existing.Subject == subject {
			s.policies = append(s.policies[:i], s.policies[i+1:]...)
			return nil
		}
	}
	return nil
}

func (s *adminModelAccessStore) ReplaceConfigPolicies(ctx context.Context, policies []modelaccess.Policy) error {
	s.policies = nil
	return s.UpsertPolicies(ctx, policies)
}

func (s *adminModelAccessStore) Close() error {
	return nil
}

func newModelAccessHandler(t *testing.T, store *adminModelAccessStore) *Handler {
	t.Helper()
	service, err := modelaccess.NewService(context.Background(), store)
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	return NewHandler(nil, nil, WithModelAccess(service))
}

func TestModelAccessEndpointsUnavailableWithoutService(t *testing.T) {
	h := NewHandler(nil, nil)
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/admin/model-access", nil)
	rec := httptest.NewRecorder()

	if err := h.ListModelAccessPolicies(e.NewContext(req, rec)); err != nil {
		t.Fatalf("ListModelAccessPolicies() failed: %v", err)
	}
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "feature_unavailable") {
		t.Fatalf("response = %d %s, want feature unavailable", rec.Code, rec.Body.String())
	}
}

func TestModelAccessEndpointsListPolicies(t *testing.T) {
	store := &adminModelAccessStore{
		policies: []modelaccess.Policy{
			{Scope: modelaccess.ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}, Source: modelaccess.SourceConfig},
			{Scope: modelaccess.ScopeLabel, Subject: "batch-workers", AllowedModels: []string{"gpt-4o-mini"}},
		},
	}
	h := newModelAccessHandler(t, store)
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/admin/model-access", nil)
	rec := httptest.NewRecorder()

	if err := h.ListModelAccessPolicies(e.NewContext(req, rec)); err != nil {
		t.Fatalf("ListModelAccessPolicies() failed: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var body modelAccessListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(body.Policies) != 2 {
		t.Fatalf("expected 2 policies, got %d", len(body.Policies))
	}
	// The snapshot lists label policies before user-path ones.
	if got := body.Policies[0]; got.Scope != "label" || got.Subject != "batch-workers" || got.UserPath != "" {
		t.Fatalf("label policy = %+v, want no user_path duplicate", got)
	}
	if got := body.Policies[1]; got.UserPath != "/teams/alpha" || got.Source != modelaccess.SourceConfig {
		t.Fatalf("user path policy = %+v", got)
	}
}

func TestModelAccessEndpointsUpsertPolicy(t *testing.T) {
	store := &adminModelAccessStore{}
	h := newModelAccessHandler(t, store)
	e := echo.New()
	req := httptest.NewRequest(
		http.MethodPut,
		"/admin/model-access",
		strings.NewReader(`{"user_path":"/teams/alpha","allowed_models":["bedrock/us.anthropic.claude-haiku-4-5-20251001-v1:0","GPT-4o"]}`),
	)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	if err := h.UpsertModelAccessPolicy(e.NewContext(req, rec)); err != nil {
		t.Fatalf("UpsertModelAccessPolicy() failed: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if len(store.policies) != 1 {
		t.Fatalf("stored policies = %+v, want one", store.policies)
	}
	stored := store.policies[0]
	if stored.Scope != modelaccess.ScopeUserPath || stored.Subject != "/teams/alpha" || stored.Source != modelaccess.SourceManual {
		t.Fatalf("stored policy = %+v", stored)
	}
	want := []string{"bedrock/us.anthropic.claude-haiku-4-5-20251001-v1:0", "gpt-4o"}
	if !slices.Equal(stored.AllowedModels, want) {
		t.Fatalf("allowed models = %v, want normalized %v", stored.AllowedModels, want)
	}
}

func TestModelAccessEndpointsUpsertMarksConfigPolicyManual(t *testing.T) {
	store := &adminModelAccessStore{
		policies: []modelaccess.Policy{
			{Scope: modelaccess.ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}, Source: modelaccess.SourceConfig},
		},
	}
	h := newModelAccessHandler(t, store)
	e := echo.New()
	req := httptest.NewRequest(
		http.MethodPut,
		"/admin/model-access",
		strings.NewReader(`{"user_path":"/teams/alpha","allowed_models":["gpt-4o-mini"]}`),
	)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	if err := h.UpsertModelAccessPolicy(e.NewContext(req, rec)); err != nil {
		t.Fatalf("UpsertModelAccessPolicy() failed: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if len(store.policies) != 1 || store.policies[0].Source != modelaccess.SourceManual {
		t.Fatalf("stored policies = %+v, want the config policy re-sourced as manual", store.policies)
	}
}

func TestModelAccessEndpointsUpsertLabelPolicy(t *testing.T) {
	store := &adminModelAccessStore{}
	h := newModelAccessHandler(t, store)
	e := echo.New()
	req := httptest.NewRequest(
		http.MethodPut,
		"/admin/model-access",
		strings.NewReader(`{"scope":"label","subject":"Batch-Workers","allowed_models":["gpt-4o"]}`),
	)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	if err := h.UpsertModelAccessPolicy(e.NewContext(req, rec)); err != nil {
		t.Fatalf("UpsertModelAccessPolicy() failed: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if len(store.policies) != 1 {
		t.Fatalf("stored policies = %+v, want one", store.policies)
	}
	if stored := store.policies[0]; stored.Scope != modelaccess.ScopeLabel || stored.Subject != "Batch-Workers" {
		t.Fatalf("stored policy = %+v, want the label subject unchanged", stored)
	}
}

func TestModelAccessEndpointsRejectInvalidRequests(t *testing.T) {
	tests := []struct {
		name string
		body string
		run  func(*Handler, *echo.Context) error
	}{
		{
			name: "missing allowed models",
			body: `{"user_path":"/teams/alpha"}`,
			run:  (*Handler).UpsertModelAccessPolicy,
		},
		{
			name: "empty allowed models",
			body: `{"user_path":"/teams/alpha","allowed_models":[]}`,
			run:  (*Handler).UpsertModelAccessPolicy,
		},
		{
			name: "blank allowed model entry",
			body: `{"user_path":"/teams/alpha","allowed_models":["  "]}`,
			run:  (*Handler).UpsertModelAccessPolicy,
		},
		{
			name: "unknown scope",
			body: `{"scope":"provider","subject":"openai","allowed_models":["gpt-4o"]}`,
			run:  (*Handler).UpsertModelAccessPolicy,
		},
		{
			name: "label policy without a subject",
			body: `{"scope":"label","allowed_models":["gpt-4o"]}`,
			run:  (*Handler).UpsertModelAccessPolicy,
		},
		{
			name: "label policy naming a user path",
			body: `{"scope":"label","user_path":"/teams/alpha","allowed_models":["gpt-4o"]}`,
			run:  (*Handler).UpsertModelAccessPolicy,
		},
		{
			name: "label policy with both subject and user path",
			body: `{"scope":"label","subject":"prod","user_path":"/teams/alpha","allowed_models":["gpt-4o"]}`,
			run:  (*Handler).UpsertModelAccessPolicy,
		},
		{
			name: "delete with unknown scope",
			body: `{"scope":"provider","subject":"openai"}`,
			run:  (*Handler).DeleteModelAccessPolicy,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &adminModelAccessStore{}
			h := newModelAccessHandler(t, store)
			e := echo.New()
			req := httptest.NewRequest(http.MethodPut, "/admin/model-access", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			if err := tt.run(h, e.NewContext(req, rec)); err != nil {
				t.Fatalf("handler failed: %v", err)
			}
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
			if len(store.policies) != 0 {
				t.Fatalf("stored policies = %+v, want none", store.policies)
			}
		})
	}
}

func TestModelAccessEndpointsDeletePolicy(t *testing.T) {
	store := &adminModelAccessStore{
		policies: []modelaccess.Policy{
			{Scope: modelaccess.ScopeUserPath, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}},
			{Scope: modelaccess.ScopeLabel, Subject: "/teams/alpha", AllowedModels: []string{"gpt-4o"}},
		},
	}
	h := newModelAccessHandler(t, store)
	e := echo.New()
	req := httptest.NewRequest(
		http.MethodDelete,
		"/admin/model-access",
		strings.NewReader(`{"scope":"label","subject":"/teams/alpha"}`),
	)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	if err := h.DeleteModelAccessPolicy(e.NewContext(req, rec)); err != nil {
		t.Fatalf("DeleteModelAccessPolicy() failed: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if len(store.policies) != 1 || store.policies[0].Scope != modelaccess.ScopeUserPath {
		t.Fatalf("stored policies after delete = %+v, want only the user-path policy", store.policies)
	}
}

func TestModelAccessEndpointsDeleteMissingPolicyReturnsNotFound(t *testing.T) {
	store := &adminModelAccessStore{deleteErr: modelaccess.ErrNotFound}
	h := newModelAccessHandler(t, store)
	e := echo.New()
	req := httptest.NewRequest(
		http.MethodDelete,
		"/admin/model-access",
		strings.NewReader(`{"user_path":"/teams/alpha"}`),
	)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	if err := h.DeleteModelAccessPolicy(e.NewContext(req, rec)); err != nil {
		t.Fatalf("DeleteModelAccessPolicy() returned handler error: %v", err)
	}
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusNotFound, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"code":"model_access_policy_not_found"`) {
		t.Fatalf("body = %s, want model_access_policy_not_found code", rec.Body.String())
	}
}
