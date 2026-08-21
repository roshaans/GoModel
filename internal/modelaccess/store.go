package modelaccess

import (
	"context"
	"errors"
	"strings"
)

var ErrNotFound = errors.New("model access policy not found")

// Store persists model access policy definitions.
type Store interface {
	ListPolicies(ctx context.Context) ([]Policy, error)
	UpsertPolicies(ctx context.Context, policies []Policy) error
	DeletePolicy(ctx context.Context, scope Scope, subject string) error
	ReplaceConfigPolicies(ctx context.Context, policies []Policy) error

	Close() error
}

// normalizePolicyKey validates and canonicalizes the identity of one policy.
func normalizePolicyKey(scope Scope, subject string) (Scope, string, error) {
	scope, err := NormalizeScope(string(scope))
	if err != nil {
		return "", "", err
	}
	subject, err = NormalizeSubject(scope, subject)
	if err != nil {
		return "", "", err
	}
	return scope, subject, nil
}

func normalizePoliciesForUpsert(policies []Policy) ([]Policy, error) {
	if len(policies) == 0 {
		return nil, nil
	}
	normalized := make([]Policy, 0, len(policies))
	seen := make(map[string]int, len(policies))
	for _, policy := range policies {
		item, err := NormalizePolicy(policy)
		if err != nil {
			return nil, err
		}
		key := policyKey(item.Scope, item.Subject)
		if existing, ok := seen[key]; ok {
			normalized[existing] = item
			continue
		}
		seen[key] = len(normalized)
		normalized = append(normalized, item)
	}
	return normalized, nil
}

func policyKey(scope Scope, subject string) string {
	return string(scope) + "\x00" + strings.TrimSpace(subject)
}
