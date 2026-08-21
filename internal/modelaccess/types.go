// Package modelaccess restricts which models a consumer may call. Policies
// are scoped to a consumer user-path subtree or a request label and carry an
// allow-list of models. When at least one policy applies to a request, the
// routed model must match the union of the applicable allow-lists; a request
// no policy applies to stays unrestricted, so deployments without policies
// keep today's behavior.
package modelaccess

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/enterpilot/gomodel/internal/core"
)

const (
	// SourceConfig marks policies seeded from static configuration.
	SourceConfig = "config"
	// SourceManual marks policies created or changed through admin APIs.
	SourceManual = "manual"
)

// Scope names what a policy restricts: a consumer user-path subtree or a
// request label.
type Scope string

const (
	// ScopeUserPath restricts a consumer subtree; the subject is a user path
	// and covers all its descendants.
	ScopeUserPath Scope = "user_path"
	// ScopeLabel restricts everything carrying one request label; the subject
	// is the label verbatim. A request carrying several labels may call any
	// model allowed by any matching label policy.
	ScopeLabel Scope = "label"
)

// Policy stores the model allow-list for one scope and subject. Entries are
// provider-qualified models ("openai/gpt-4o") or bare model ids ("gpt-4o",
// matching any provider), compared with the same semantics as rate-limit
// model subjects.
type Policy struct {
	Scope         Scope     `json:"scope" bson:"scope"`
	Subject       string    `json:"subject" bson:"subject"`
	AllowedModels []string  `json:"allowed_models" bson:"allowed_models"`
	Source        string    `json:"source,omitempty" bson:"source,omitempty"`
	CreatedAt     time.Time `json:"created_at" bson:"created_at"`
	UpdatedAt     time.Time `json:"updated_at" bson:"updated_at"`
}

// Subjects identifies the dimensions one request can be restricted by.
// UserPath and Labels are known at ingress; Provider and Model are the
// resolved route (provider name and provider-qualified model).
type Subjects struct {
	UserPath string
	Labels   []string
	Provider string
	Model    string
}

// appliesTo reports whether the policy covers the request subjects.
func (p Policy) appliesTo(s Subjects) bool {
	if p.Scope == ScopeLabel {
		return slices.Contains(s.Labels, p.Subject)
	}
	return policyAppliesToPath(p.Subject, s.UserPath)
}

// Allows reports whether the policy's allow-list covers the routed model.
func (p Policy) Allows(provider, model string) bool {
	for _, allowed := range p.AllowedModels {
		if modelSubjectMatches(allowed, provider, model) {
			return true
		}
	}
	return false
}

// SubjectLabel names the policy subject for error messages and logs.
func (p Policy) SubjectLabel() string {
	if p.Scope == ScopeLabel {
		return "label " + p.Subject
	}
	return p.Subject
}

// policyAppliesToPath reports whether a policy path covers the request path,
// using the same subtree semantics as budgets and rate limits.
func policyAppliesToPath(policyPath, requestPath string) bool {
	policyPath = strings.TrimSpace(policyPath)
	requestPath = strings.TrimSpace(requestPath)
	if policyPath == "/" {
		return true
	}
	return requestPath == policyPath || strings.HasPrefix(requestPath, policyPath+"/")
}

// modelSubjectMatches compares an allow-list entry against the routed model,
// mirroring the rate-limit model rule semantics. The entry may be
// provider-qualified or bare; the routed model may arrive either way too, so
// both spellings are candidates.
func modelSubjectMatches(subject, provider, model string) bool {
	if model == "" {
		return false
	}
	if strings.EqualFold(subject, model) {
		return true
	}
	if provider == "" {
		return false
	}
	prefix := provider + "/"
	if strings.EqualFold(subject, prefix+model) {
		return true
	}
	return len(model) > len(prefix) &&
		strings.EqualFold(model[:len(prefix)], prefix) &&
		strings.EqualFold(subject, model[len(prefix):])
}

// DeniedError indicates the routed model is outside every applicable
// allow-list. The message names the subjects and the model but never any
// request content.
type DeniedError struct {
	Model    string
	Policies []Policy
}

func (e *DeniedError) Error() string {
	if e == nil {
		return ""
	}
	labels := make([]string, 0, len(e.Policies))
	for _, policy := range e.Policies {
		labels = append(labels, policy.SubjectLabel())
	}
	return fmt.Sprintf("model access denied for %s: model %s is not in the allowed model set",
		strings.Join(labels, ", "), e.Model)
}

func NormalizeUserPath(raw string) (string, error) {
	path, err := core.NormalizeUserPath(raw)
	if err != nil {
		return "", err
	}
	if path == "" {
		return "/", nil
	}
	return path, nil
}

// NormalizeScope canonicalizes a policy scope name. An empty scope means
// user_path, matching the budget and rate-limit request conventions.
func NormalizeScope(raw string) (Scope, error) {
	switch Scope(strings.ToLower(strings.TrimSpace(raw))) {
	case "", ScopeUserPath:
		return ScopeUserPath, nil
	case ScopeLabel:
		return ScopeLabel, nil
	default:
		return "", fmt.Errorf("scope must be one of user_path, label")
	}
}

// NormalizeSubject canonicalizes a policy subject for its scope. Label
// subjects keep their case: they are compared verbatim against the labels
// tagging attaches to requests, the same way label budgets compare them.
func NormalizeSubject(scope Scope, subject string) (string, error) {
	if scope != ScopeLabel {
		return NormalizeUserPath(subject)
	}
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return "", fmt.Errorf("label policy subject is required")
	}
	return subject, nil
}

// NormalizeAllowedModels canonicalizes an allow-list. Entries are lowercased
// so storage matches the case-insensitive matching, and duplicates collapse
// onto the first occurrence.
func NormalizeAllowedModels(models []string) ([]string, error) {
	if len(models) == 0 {
		return nil, fmt.Errorf("allowed_models must name at least one model")
	}
	normalized := make([]string, 0, len(models))
	for _, model := range models {
		// Lowercased for the same reason as model rate-limit subjects: without
		// this, "OpenAI/GPT-4o" and "openai/gpt-4o" would persist as two
		// entries that both match the same requests.
		model = strings.ToLower(strings.TrimSpace(model))
		if model == "" {
			return nil, fmt.Errorf("allowed_models entries must not be empty")
		}
		if strings.HasPrefix(model, "/") || strings.HasSuffix(model, "/") {
			return nil, fmt.Errorf("allowed_models entry %q must not start or end with a slash", model)
		}
		if !slices.Contains(normalized, model) {
			normalized = append(normalized, model)
		}
	}
	return normalized, nil
}

func NormalizePolicy(p Policy) (Policy, error) {
	scope, err := NormalizeScope(string(p.Scope))
	if err != nil {
		return Policy{}, err
	}
	p.Scope = scope
	subject, err := NormalizeSubject(scope, p.Subject)
	if err != nil {
		return Policy{}, err
	}
	p.Subject = subject
	models, err := NormalizeAllowedModels(p.AllowedModels)
	if err != nil {
		return Policy{}, err
	}
	p.AllowedModels = models
	p.Source = strings.TrimSpace(p.Source)
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	return p, nil
}
