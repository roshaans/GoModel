package modelaccess

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// ErrUnavailable indicates a model access service was used without an
// initialized store.
var ErrUnavailable = errors.New("model access service is unavailable")

const defaultRefreshInterval = time.Minute

// Service enforces model access policies against an in-memory snapshot that
// Refresh reloads from the store, so the per-request check never touches the
// database.
type Service struct {
	store Store
	mu    sync.RWMutex

	policies []Policy
}

func NewService(ctx context.Context, store Store) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("model access store is required")
	}
	service := &Service{store: store}
	if err := service.Refresh(ctx); err != nil {
		return nil, err
	}
	return service, nil
}

func (s *Service) Refresh(ctx context.Context) error {
	if s == nil || s.store == nil {
		return ErrUnavailable
	}
	policies, err := s.store.ListPolicies(ctx)
	if err != nil {
		return err
	}
	slices.SortStableFunc(policies, func(a, b Policy) int {
		return cmp.Or(
			cmp.Compare(a.Scope, b.Scope),
			cmp.Compare(a.Subject, b.Subject),
		)
	})
	s.mu.Lock()
	s.policies = policies
	s.mu.Unlock()
	return nil
}

// StartBackgroundRefresh periodically reloads policies from storage until
// stopped, so admin changes made through another gateway instance take effect
// here too.
func (s *Service) StartBackgroundRefresh(interval time.Duration) func() {
	if interval <= 0 {
		interval = defaultRefreshInterval
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var once sync.Once

	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				refreshCtx, refreshCancel := context.WithTimeout(ctx, 30*time.Second)
				_ = s.Refresh(refreshCtx)
				refreshCancel()
			}
		}
	}()

	return func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
}

func (s *Service) UpsertPolicies(ctx context.Context, policies []Policy) error {
	if s == nil || s.store == nil {
		return ErrUnavailable
	}
	if err := s.store.UpsertPolicies(ctx, policies); err != nil {
		return err
	}
	return s.Refresh(ctx)
}

func (s *Service) DeletePolicy(ctx context.Context, scope Scope, subject string) error {
	if s == nil || s.store == nil {
		return ErrUnavailable
	}
	scope, subject, err := normalizePolicyKey(scope, subject)
	if err != nil {
		return err
	}
	if err := s.store.DeletePolicy(ctx, scope, subject); err != nil {
		return err
	}
	return s.Refresh(ctx)
}

func (s *Service) ReplaceConfigPolicies(ctx context.Context, policies []Policy) error {
	if s == nil || s.store == nil {
		return ErrUnavailable
	}
	if err := s.store.ReplaceConfigPolicies(ctx, policies); err != nil {
		return err
	}
	return s.Refresh(ctx)
}

func (s *Service) Policies() []Policy {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Policy(nil), s.policies...)
}

// Check admits or rejects the routed model against the policies covering the
// request subjects. When no policy applies the request is unrestricted; when
// one or more apply, the model must match the union of their allow-lists or
// the check returns a DeniedError.
func (s *Service) Check(subjects Subjects) error {
	if s == nil {
		return nil
	}
	// Without a resolved model there is nothing to restrict (batch submissions
	// resolve their routes per entry, after admission).
	if subjects.Model == "" {
		return nil
	}
	userPath, err := NormalizeUserPath(subjects.UserPath)
	if err != nil {
		return err
	}
	resolved := subjects
	resolved.UserPath = userPath

	// Refresh publishes a freshly built slice rather than mutating the current
	// one, so the matching pass needs no copy.
	s.mu.RLock()
	policies := s.policies
	s.mu.RUnlock()

	var matching []Policy
	for _, policy := range policies {
		if !policy.appliesTo(resolved) {
			continue
		}
		if policy.Allows(resolved.Provider, resolved.Model) {
			return nil
		}
		matching = append(matching, policy)
	}
	if len(matching) == 0 {
		return nil
	}
	return &DeniedError{Model: resolved.Model, Policies: matching}
}
