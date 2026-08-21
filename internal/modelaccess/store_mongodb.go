package modelaccess

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type MongoDBStore struct {
	policies *mongo.Collection
}

func NewMongoDBStore(ctx context.Context, database *mongo.Database) (*MongoDBStore, error) {
	if database == nil {
		return nil, fmt.Errorf("database is required")
	}
	store := &MongoDBStore{
		policies: database.Collection("model_access_policies"),
	}
	_, err := store.policies.Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys:    bson.D{{Key: "scope", Value: 1}, {Key: "subject", Value: 1}},
		Options: options.Index().SetUnique(true),
	})
	if err != nil {
		return nil, fmt.Errorf("create model access indexes: %w", err)
	}
	return store, nil
}

func (s *MongoDBStore) ListPolicies(ctx context.Context) ([]Policy, error) {
	cursor, err := s.policies.Find(ctx, bson.D{}, options.Find().SetSort(
		bson.D{{Key: "scope", Value: 1}, {Key: "subject", Value: 1}}))
	if err != nil {
		return nil, fmt.Errorf("list model access policies: %w", err)
	}
	defer cursor.Close(ctx)

	policies := make([]Policy, 0)
	for cursor.Next(ctx) {
		var policy Policy
		if err := cursor.Decode(&policy); err != nil {
			return nil, fmt.Errorf("decode model access policy: %w", err)
		}
		policies = append(policies, policy)
	}
	if err := cursor.Err(); err != nil {
		return nil, fmt.Errorf("iterate model access policies: %w", err)
	}
	return policies, nil
}

func (s *MongoDBStore) UpsertPolicies(ctx context.Context, policies []Policy) error {
	policies, err := normalizePoliciesForUpsert(policies)
	if err != nil {
		return err
	}
	return s.upsertNormalizedPolicies(ctx, policies)
}

func (s *MongoDBStore) upsertNormalizedPolicies(ctx context.Context, policies []Policy) error {
	if len(policies) == 0 {
		return nil
	}
	models := make([]mongo.WriteModel, 0, len(policies))
	for _, policy := range policies {
		filter := mongoPolicyKey(policy.Scope, policy.Subject)
		update := bson.D{{Key: "$set", Value: bson.D{
			{Key: "scope", Value: policy.Scope},
			{Key: "subject", Value: policy.Subject},
			{Key: "allowed_models", Value: policy.AllowedModels},
			{Key: "source", Value: policy.Source},
			{Key: "updated_at", Value: policy.UpdatedAt},
		}}, {Key: "$setOnInsert", Value: bson.D{
			{Key: "created_at", Value: policy.CreatedAt},
		}}}
		models = append(models, mongo.NewUpdateOneModel().
			SetFilter(filter).
			SetUpdate(update).
			SetUpsert(true))
	}
	if _, err := s.policies.BulkWrite(ctx, models); err != nil {
		return fmt.Errorf("upsert %d model access policies: %w", len(policies), err)
	}
	return nil
}

func (s *MongoDBStore) DeletePolicy(ctx context.Context, scope Scope, subject string) error {
	scope, subject, err := normalizePolicyKey(scope, subject)
	if err != nil {
		return err
	}
	result, err := s.policies.DeleteOne(ctx, mongoPolicyKey(scope, subject))
	if err != nil {
		return fmt.Errorf("delete model access policy %s %s: %w", scope, subject, err)
	}
	if result.DeletedCount == 0 {
		return fmt.Errorf("%w: %s %s", ErrNotFound, scope, subject)
	}
	return nil
}

// mongoPolicyKey is the document filter identifying one policy.
func mongoPolicyKey(scope Scope, subject string) bson.D {
	return bson.D{
		{Key: "scope", Value: scope},
		{Key: "subject", Value: subject},
	}
}

func (s *MongoDBStore) ReplaceConfigPolicies(ctx context.Context, policies []Policy) error {
	policies, err := normalizePoliciesForUpsert(policies)
	if err != nil {
		return err
	}
	for i := range policies {
		policies[i].Source = SourceConfig
	}

	session, err := s.policies.Database().Client().StartSession()
	if err != nil {
		return fmt.Errorf("start config model access replacement transaction: %w", err)
	}
	defer session.EndSession(ctx)

	_, err = session.WithTransaction(ctx, func(txCtx context.Context) (any, error) {
		if err := s.replaceConfigPolicies(txCtx, policies); err != nil {
			if isMongoTransactionCapabilityError(err) {
				return nil, &mongoTransactionFallbackError{err: err}
			}
			return nil, err
		}
		return nil, nil
	})
	if err != nil {
		if fallbackErr := mongoTransactionFallbackCause(err); fallbackErr != nil || isMongoTransactionCapabilityError(err) {
			if fallbackErr == nil {
				fallbackErr = err
			}
			slog.Warn("MongoDB transactions unavailable for model access config replacement; falling back to non-transactional update", "error", fallbackErr)
			if err := s.replaceConfigPolicies(ctx, policies); err != nil {
				return fmt.Errorf("replace config model access policies without transaction: %w", errors.Join(fallbackErr, err))
			}
			return nil
		}
		return fmt.Errorf("replace config model access policies transaction: %w", err)
	}
	return nil
}

func (s *MongoDBStore) replaceConfigPolicies(ctx context.Context, policies []Policy) error {
	filter := bson.D{{Key: "source", Value: SourceConfig}}
	if len(policies) > 0 {
		keep := make(bson.A, 0, len(policies))
		for _, policy := range policies {
			keep = append(keep, mongoPolicyKey(policy.Scope, policy.Subject))
		}
		filter = append(filter, bson.E{Key: "$nor", Value: keep})
	}
	if _, err := s.policies.DeleteMany(ctx, filter); err != nil {
		return fmt.Errorf("delete old config model access policies: %w", err)
	}
	configPolicies, err := s.configPoliciesWithoutManualCollisions(ctx, policies)
	if err != nil {
		return err
	}
	return s.upsertNormalizedPolicies(ctx, configPolicies)
}

func (s *MongoDBStore) configPoliciesWithoutManualCollisions(ctx context.Context, policies []Policy) ([]Policy, error) {
	if len(policies) == 0 {
		return nil, nil
	}
	keys := make(bson.A, 0, len(policies))
	for _, policy := range policies {
		keys = append(keys, mongoPolicyKey(policy.Scope, policy.Subject))
	}
	cursor, err := s.policies.Find(ctx, bson.D{{Key: "$or", Value: keys}})
	if err != nil {
		return nil, fmt.Errorf("find existing config model access collisions: %w", err)
	}
	defer cursor.Close(ctx)

	existingSources := make(map[string]string, len(policies))
	for cursor.Next(ctx) {
		var existing Policy
		if err := cursor.Decode(&existing); err != nil {
			return nil, fmt.Errorf("decode existing model access collision: %w", err)
		}
		existingSources[policyKey(existing.Scope, existing.Subject)] = existing.Source
	}
	if err := cursor.Err(); err != nil {
		return nil, fmt.Errorf("iterate existing model access collisions: %w", err)
	}

	filtered := make([]Policy, 0, len(policies))
	for _, policy := range policies {
		if source, ok := existingSources[policyKey(policy.Scope, policy.Subject)]; ok && source != "" && source != SourceConfig {
			continue
		}
		filtered = append(filtered, policy)
	}
	return filtered, nil
}

func (s *MongoDBStore) Close() error {
	return nil
}

type mongoTransactionFallbackError struct {
	err error
}

func (e *mongoTransactionFallbackError) Error() string {
	if e == nil || e.err == nil {
		return ""
	}
	return e.err.Error()
}

func mongoTransactionFallbackCause(err error) error {
	var fallbackErr *mongoTransactionFallbackError
	if errors.As(err, &fallbackErr) {
		return fallbackErr.err
	}
	return nil
}

func isMongoTransactionCapabilityError(err error) bool {
	if err == nil {
		return false
	}
	var commandErr mongo.CommandError
	if errors.As(err, &commandErr) && commandErr.HasErrorCode(20) {
		return true
	}
	var labeled mongo.LabeledError
	if errors.As(err, &labeled) && labeled.HasErrorLabel("TransientTransactionError") {
		message := strings.ToLower(err.Error())
		return strings.Contains(message, "transaction") &&
			(strings.Contains(message, "not supported") ||
				strings.Contains(message, "not allowed") ||
				strings.Contains(message, "replica set"))
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "transaction numbers are only allowed on a replica set member or mongos")
}
