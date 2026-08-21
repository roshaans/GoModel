package modelaccess

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/enterpilot/gomodel/internal/storage/sqlx"
)

// SQLStore stores model access policies in a SQL database.
type SQLStore struct {
	db sqlx.DB
}

var sqlModelAccessSchema = []string{
	`CREATE TABLE IF NOT EXISTS model_access_policies (
		scope TEXT NOT NULL DEFAULT 'user_path',
		subject TEXT NOT NULL,
		allowed_models TEXT NOT NULL,
		source TEXT NOT NULL DEFAULT '',
		created_at ` + sqlx.TypeInt64 + ` NOT NULL,
		updated_at ` + sqlx.TypeInt64 + ` NOT NULL,
		PRIMARY KEY (scope, subject)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_model_access_policies_subject ON model_access_policies(scope, subject)`,
}

// upsertPolicySQL preserves a manually edited policy against a config re-seed:
// a column is only overwritten when the incoming or stored row is manual, or
// when both are config-sourced.
const upsertPolicySQL = `
	INSERT INTO model_access_policies (scope, subject, allowed_models, source, created_at, updated_at)
	VALUES (?, ?, ?, ?, ?, ?)
	ON CONFLICT(scope, subject) DO UPDATE SET
		allowed_models = CASE WHEN excluded.source = ? OR model_access_policies.source = ? THEN excluded.allowed_models ELSE model_access_policies.allowed_models END,
		source = CASE WHEN excluded.source = ? OR model_access_policies.source = ? THEN excluded.source ELSE model_access_policies.source END,
		updated_at = CASE WHEN excluded.source = ? OR model_access_policies.source = ? THEN excluded.updated_at ELSE model_access_policies.updated_at END
`

// NewSQLStore creates the model access tables and indexes if needed.
func NewSQLStore(ctx context.Context, db sqlx.DB) (*SQLStore, error) {
	if db == nil {
		return nil, fmt.Errorf("database connection is required")
	}
	if err := db.Schema(ctx, sqlModelAccessSchema...); err != nil {
		return nil, fmt.Errorf("failed to create model access tables: %w", err)
	}
	return &SQLStore{db: db}, nil
}

func (s *SQLStore) ListPolicies(ctx context.Context) ([]Policy, error) {
	rows, err := s.db.Query(ctx, `
		SELECT scope, subject, allowed_models, source, created_at, updated_at
		FROM model_access_policies
		ORDER BY scope ASC, subject ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list model access policies: %w", err)
	}
	defer rows.Close()

	var policies []Policy
	for rows.Next() {
		policy, err := scanSQLPolicy(rows)
		if err != nil {
			return nil, err
		}
		policies = append(policies, policy)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate model access policies: %w", err)
	}
	return policies, nil
}

func (s *SQLStore) UpsertPolicies(ctx context.Context, policies []Policy) error {
	policies, err := normalizePoliciesForUpsert(policies)
	if err != nil {
		return err
	}
	if len(policies) == 0 {
		return nil
	}
	return s.db.InTx(ctx, func(q sqlx.Querier) error {
		return upsertPolicies(ctx, q, policies)
	})
}

func (s *SQLStore) DeletePolicy(ctx context.Context, scope Scope, subject string) error {
	scope, subject, err := normalizePolicyKey(scope, subject)
	if err != nil {
		return err
	}
	affected, err := s.db.Exec(ctx, `
		DELETE FROM model_access_policies
		WHERE scope = ? AND subject = ?
	`, scope, subject)
	if err != nil {
		return fmt.Errorf("delete model access policy %s %s: %w", scope, subject, err)
	}
	if affected == 0 {
		return fmt.Errorf("%w: %s %s", ErrNotFound, scope, subject)
	}
	return nil
}

func (s *SQLStore) ReplaceConfigPolicies(ctx context.Context, policies []Policy) error {
	policies, err := normalizePoliciesForUpsert(policies)
	if err != nil {
		return err
	}
	for i := range policies {
		policies[i].Source = SourceConfig
	}

	return s.db.InTx(ctx, func(q sqlx.Querier) error {
		// Drop the config-sourced policies that are no longer declared, leaving
		// manually created ones alone.
		query := `DELETE FROM model_access_policies WHERE source = ?`
		args := []any{SourceConfig}
		if len(policies) > 0 {
			conditions := make([]string, 0, len(policies))
			for _, policy := range policies {
				conditions = append(conditions, `(scope = ? AND subject = ?)`)
				args = append(args, policy.Scope, policy.Subject)
			}
			query += ` AND NOT (` + strings.Join(conditions, " OR ") + `)`
		}
		if _, err := q.Exec(ctx, query, args...); err != nil {
			return fmt.Errorf("delete old config model access policies: %w", err)
		}
		return upsertPolicies(ctx, q, policies)
	})
}

func (s *SQLStore) Close() error {
	return nil
}

func upsertPolicies(ctx context.Context, q sqlx.Querier, policies []Policy) error {
	for _, policy := range policies {
		models, err := json.Marshal(policy.AllowedModels)
		if err != nil {
			return fmt.Errorf("encode allowed models for %s %s: %w", policy.Scope, policy.Subject, err)
		}
		_, err = q.Exec(ctx, upsertPolicySQL,
			policy.Scope,
			policy.Subject,
			string(models),
			policy.Source,
			policy.CreatedAt.Unix(),
			policy.UpdatedAt.Unix(),
			SourceManual, SourceConfig,
			SourceManual, SourceConfig,
			SourceManual, SourceConfig,
		)
		if err != nil {
			return fmt.Errorf("upsert model access policy %s %s: %w", policy.Scope, policy.Subject, err)
		}
	}
	return nil
}

func scanSQLPolicy(scanner sqlx.Row) (Policy, error) {
	var policy Policy
	var models string
	var createdAt, updatedAt int64
	if err := scanner.Scan(
		&policy.Scope,
		&policy.Subject,
		&models,
		&policy.Source,
		&createdAt,
		&updatedAt,
	); err != nil {
		return Policy{}, fmt.Errorf("scan model access policy: %w", err)
	}
	if err := json.Unmarshal([]byte(models), &policy.AllowedModels); err != nil {
		return Policy{}, fmt.Errorf("decode allowed models for %s %s: %w", policy.Scope, policy.Subject, err)
	}
	policy.CreatedAt = time.Unix(createdAt, 0).UTC()
	policy.UpdatedAt = time.Unix(updatedAt, 0).UTC()
	return policy, nil
}
