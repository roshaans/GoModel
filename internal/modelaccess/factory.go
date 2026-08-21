package modelaccess

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/enterpilot/gomodel/config"
	"github.com/enterpilot/gomodel/internal/storage"
	"github.com/enterpilot/gomodel/internal/storage/sqlx"
)

// Result holds the initialized model access service and any owned resources.
type Result struct {
	Service *Service
	Store   Store

	stopRefresh func()
	closeOnce   sync.Once
	closeErr    error
}

// Close releases resources held by the model access subsystem.
func (r *Result) Close() error {
	if r == nil {
		return nil
	}
	r.closeOnce.Do(func() {
		if r.stopRefresh != nil {
			r.stopRefresh()
			r.stopRefresh = nil
		}

		var errs []error
		if r.Store != nil {
			if err := r.Store.Close(); err != nil {
				errs = append(errs, fmt.Errorf("store close: %w", err))
			}
		}
		if len(errs) > 0 {
			r.closeErr = fmt.Errorf("close errors: %w", errors.Join(errs...))
		}
	})
	return r.closeErr
}

// New creates a model access subsystem using an existing storage connection.
// The subsystem is always on: with no policies configured every request stays
// unrestricted, so there is no enable toggle to mirror.
func New(ctx context.Context, cfg *config.Config, shared storage.Storage) (*Result, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is required")
	}
	if shared == nil {
		return nil, fmt.Errorf("shared storage is required")
	}
	return newResult(ctx, cfg, shared)
}

func newResult(ctx context.Context, cfg *config.Config, storeConn storage.Storage) (*Result, error) {
	store, err := createStore(ctx, storeConn)
	if err != nil {
		return nil, err
	}
	service, err := NewService(ctx, store)
	if err != nil {
		return nil, err
	}
	if err := seedConfiguredPolicies(ctx, service, cfg.ModelAccess); err != nil {
		return nil, err
	}
	return &Result{
		Service:     service,
		Store:       store,
		stopRefresh: service.StartBackgroundRefresh(defaultRefreshInterval),
	}, nil
}

func createStore(ctx context.Context, store storage.Storage) (Store, error) {
	return storage.ResolveSQLBackend[Store](
		ctx,
		store,
		func(db sqlx.DB) (Store, error) { return NewSQLStore(ctx, db) },
		func(db *mongo.Database) (Store, error) { return NewMongoDBStore(ctx, db) },
	)
}

func seedConfiguredPolicies(ctx context.Context, service *Service, cfg config.ModelAccessConfig) error {
	if service == nil {
		return nil
	}
	policies := make([]Policy, 0, len(cfg.UserPaths)+len(cfg.Labels))
	for _, entry := range cfg.UserPaths {
		seeded, err := seedPolicy(ScopeUserPath, entry.Path, entry.AllowedModels)
		if err != nil {
			return err
		}
		policies = append(policies, seeded)
	}
	for _, entry := range cfg.Labels {
		seeded, err := seedPolicy(ScopeLabel, entry.Label, entry.AllowedModels)
		if err != nil {
			return err
		}
		policies = append(policies, seeded)
	}
	return service.ReplaceConfigPolicies(ctx, policies)
}

func seedPolicy(scope Scope, rawSubject string, allowedModels []string) (Policy, error) {
	subject, err := NormalizeSubject(scope, rawSubject)
	if err != nil {
		return Policy{}, fmt.Errorf("invalid model access %s %q: %w", scope, rawSubject, err)
	}
	models, err := NormalizeAllowedModels(allowedModels)
	if err != nil {
		return Policy{}, fmt.Errorf("invalid model access %s %q: %w", scope, subject, err)
	}
	return Policy{
		Scope:         scope,
		Subject:       subject,
		AllowedModels: models,
		Source:        SourceConfig,
	}, nil
}
