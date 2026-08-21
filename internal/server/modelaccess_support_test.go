package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v5"

	"github.com/enterpilot/gomodel/internal/core"
	"github.com/enterpilot/gomodel/internal/modelaccess"
	"github.com/enterpilot/gomodel/internal/ratelimit"
)

// staticPolicyStore serves a fixed policy set so tests can build a real
// modelaccess.Service without a database.
type staticPolicyStore struct {
	policies []modelaccess.Policy
}

func (s *staticPolicyStore) ListPolicies(context.Context) ([]modelaccess.Policy, error) {
	return append([]modelaccess.Policy(nil), s.policies...), nil
}
func (s *staticPolicyStore) UpsertPolicies(context.Context, []modelaccess.Policy) error { return nil }
func (s *staticPolicyStore) DeletePolicy(context.Context, modelaccess.Scope, string) error {
	return nil
}
func (s *staticPolicyStore) ReplaceConfigPolicies(context.Context, []modelaccess.Policy) error {
	return nil
}
func (s *staticPolicyStore) Close() error { return nil }

func newTestModelAccessService(t *testing.T, policies ...modelaccess.Policy) *modelaccess.Service {
	t.Helper()
	normalized := make([]modelaccess.Policy, 0, len(policies))
	for _, policy := range policies {
		item, err := modelaccess.NormalizePolicy(policy)
		if err != nil {
			t.Fatalf("NormalizePolicy() failed: %v", err)
		}
		normalized = append(normalized, item)
	}
	service, err := modelaccess.NewService(context.Background(), &staticPolicyStore{policies: normalized})
	if err != nil {
		t.Fatalf("NewService() failed: %v", err)
	}
	return service
}

func modelAccessPolicyFor(path string, models ...string) modelaccess.Policy {
	return modelaccess.Policy{Scope: modelaccess.ScopeUserPath, Subject: path, AllowedModels: models}
}

type countingModelAccessChecker struct {
	calls    int
	subjects modelaccess.Subjects
	err      error
}

func (c *countingModelAccessChecker) Check(subjects modelaccess.Subjects) error {
	c.calls++
	c.subjects = subjects
	return c.err
}

func TestEnforceModelAccessNilCheckerIsNoop(t *testing.T) {
	c, _ := newRateLimitTestContext("/teams/alpha")
	if err := enforceModelAccess(c, nil, rateLimitRoute{provider: "openai", model: "openai/gpt-4o"}); err != nil {
		t.Fatalf("enforceModelAccess() error = %v", err)
	}
}

func TestEnforceModelAccessSkipsUnknownRoutes(t *testing.T) {
	checker := &countingModelAccessChecker{}
	c, _ := newRateLimitTestContext("/teams/alpha")
	if err := enforceModelAccess(c, checker, rateLimitRoute{}); err != nil {
		t.Fatalf("enforceModelAccess() error = %v", err)
	}
	if checker.calls != 0 {
		t.Fatalf("model access checker was called %d times for an unknown route, want 0", checker.calls)
	}
}

func TestEnforceModelAccessPassesSubjectsFromContext(t *testing.T) {
	checker := &countingModelAccessChecker{}
	e := echo.New()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	ctx := core.WithEffectiveUserPath(req.Context(), "/teams/alpha")
	ctx = core.WithRequestLabels(ctx, []string{"batch-workers"})
	c := e.NewContext(req.WithContext(ctx), httptest.NewRecorder())

	if err := enforceModelAccess(c, checker, rateLimitRoute{provider: "openai", model: "openai/gpt-4o"}); err != nil {
		t.Fatalf("enforceModelAccess() error = %v", err)
	}
	if checker.calls != 1 {
		t.Fatalf("model access checker was called %d times, want 1", checker.calls)
	}
	subjects := checker.subjects
	if subjects.UserPath != "/teams/alpha" || subjects.Provider != "openai" || subjects.Model != "openai/gpt-4o" {
		t.Fatalf("checker subjects = %+v", subjects)
	}
	if len(subjects.Labels) != 1 || subjects.Labels[0] != "batch-workers" {
		t.Fatalf("checker labels = %v, want the request labels", subjects.Labels)
	}
}

func TestEnforceModelAccessDefaultsUserPathToRoot(t *testing.T) {
	checker := &countingModelAccessChecker{}
	c, _ := newRateLimitTestContext("")
	if err := enforceModelAccess(c, checker, rateLimitRoute{provider: "openai", model: "openai/gpt-4o"}); err != nil {
		t.Fatalf("enforceModelAccess() error = %v", err)
	}
	if checker.subjects.UserPath != "/" {
		t.Fatalf("user path = %q, want /", checker.subjects.UserPath)
	}
}

func TestModelAccessDeniedResponseMapping(t *testing.T) {
	e := echo.New()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	err := modelAccessCheckError(&modelaccess.DeniedError{
		Model: "openai/gpt-4o",
		Policies: []modelaccess.Policy{
			{Scope: modelaccess.ScopeUserPath, Subject: "/teams/alpha"},
		},
	})
	if err := handleError(c, err); err != nil {
		t.Fatalf("handleError() error = %v", err)
	}

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d body=%s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"code":"model_access_denied"`) {
		t.Fatalf("body = %s, want model_access_denied code", body)
	}
	if !strings.Contains(body, "/teams/alpha") || !strings.Contains(body, "openai/gpt-4o") {
		t.Fatalf("body = %s, want the subject and model named", body)
	}
}

func TestModelAccessCheckFailedResponseMapping(t *testing.T) {
	e := echo.New()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	err := modelAccessCheckError(errors.New("backend details should not leak"))
	if err := handleError(c, err); err != nil {
		t.Fatalf("handleError() error = %v", err)
	}

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"code":"model_access_check_failed"`) {
		t.Fatalf("body = %s, want model_access_check_failed code", body)
	}
	if strings.Contains(body, "backend details should not leak") {
		t.Fatalf("body leaked wrapped error detail: %s", body)
	}
}

// The shared admission sequence admits an allowed model and still runs the
// rate limit and budget gates behind it.
func TestEnforceAdmissionAdmitsAllowedModel(t *testing.T) {
	access := newTestModelAccessService(t, modelAccessPolicyFor("/teams/alpha", "gpt-4o"))
	limiter := newTestRateLimitService(t, rateLimitRuleWithRequests("/", 10))
	checker := &countingBudgetChecker{}
	route := rateLimitRoute{provider: "openai", model: "openai/gpt-4o"}

	c, _ := newRateLimitTestContext("/teams/alpha")
	adm, err := enforceAdmission(c, limiter, checker, access, route)
	if err != nil {
		t.Fatalf("enforceAdmission() error = %v", err)
	}
	adm.release()
	if checker.calls != 1 {
		t.Fatalf("budget checker calls = %d, want 1", checker.calls)
	}
}

// A policy-denied model is a 403 before any rate limit or budget work: the
// denial must not consume request windows or reach the budget checker.
func TestEnforceAdmissionRejectsDeniedModel(t *testing.T) {
	access := newTestModelAccessService(t, modelAccessPolicyFor("/teams/alpha", "gpt-4o"))
	limiter := newTestRateLimitService(t, rateLimitRuleWithRequests("/", 10))
	checker := &countingBudgetChecker{}
	route := rateLimitRoute{provider: "openai", model: "openai/gpt-4o-mini"}

	c, _ := newRateLimitTestContext("/teams/alpha")
	_, err := enforceAdmission(c, limiter, checker, access, route)
	if err == nil {
		t.Fatal("enforceAdmission() admitted a policy-denied model")
	}
	var gatewayErr *core.GatewayError
	if !errors.As(err, &gatewayErr) || gatewayErr.HTTPStatusCode() != http.StatusForbidden {
		t.Fatalf("error = %v, want 403 gateway error", err)
	}
	if gatewayErr.Code == nil || *gatewayErr.Code != "model_access_denied" {
		t.Fatalf("error code = %v, want model_access_denied", gatewayErr.Code)
	}
	if checker.calls != 0 {
		t.Fatalf("budget checker calls = %d, want 0 for a denied model", checker.calls)
	}
	for _, status := range limiter.Statuses(time.Now().UTC()) {
		if status.Rule.Scope == ratelimit.ScopeUserPath && status.RequestsUsed != 0 {
			t.Fatalf("request window used = %d, want 0 (denied requests must not count)", status.RequestsUsed)
		}
	}
}

// A consumer with no applicable policy keeps today's behavior.
func TestEnforceAdmissionUnrestrictedWithoutPolicies(t *testing.T) {
	access := newTestModelAccessService(t, modelAccessPolicyFor("/teams/alpha", "gpt-4o"))
	checker := &countingBudgetChecker{}
	route := rateLimitRoute{provider: "openai", model: "openai/gpt-4o-mini"}

	c, _ := newRateLimitTestContext("/teams/beta")
	adm, err := enforceAdmission(c, nil, checker, access, route)
	if err != nil {
		t.Fatalf("enforceAdmission() error = %v, want admit for an uncovered subject", err)
	}
	adm.release()
}
