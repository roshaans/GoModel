package config

import (
	"fmt"
	"strings"

	"github.com/enterpilot/gomodel/internal/core"
)

// ModelAccessConfig declares which models a consumer subtree or request label
// may call. A subject with no policy stays unrestricted, so the feature needs
// no enable toggle: an empty config is a no-op.
type ModelAccessConfig struct {
	// UserPaths declares model allow-lists by tracked user path. A policy
	// covers the path and all its descendants.
	UserPaths []ModelAccessUserPathConfig `yaml:"user_paths"`

	// Labels declares model allow-lists by request label. A request carrying
	// several labels may call any model allowed by any matching label policy.
	//
	// Labels have no env-var form: they are matched verbatim and may contain
	// characters and casing that env var names cannot express. Declare them
	// here or through the admin API.
	Labels []ModelAccessLabelConfig `yaml:"labels"`
}

// ModelAccessUserPathConfig declares the model allow-list for a user path.
type ModelAccessUserPathConfig struct {
	Path          string   `yaml:"path"`
	AllowedModels []string `yaml:"allowed_models"`
}

// ModelAccessLabelConfig declares the model allow-list for a request label.
type ModelAccessLabelConfig struct {
	Label         string   `yaml:"label"`
	AllowedModels []string `yaml:"allowed_models"`
}

func validateModelAccessConfig(cfg *ModelAccessConfig) error {
	if cfg == nil {
		return nil
	}
	seen := make(map[string]struct{})
	for pathIdx, entry := range cfg.UserPaths {
		field := fmt.Sprintf("model_access.user_paths[%d]", pathIdx)
		if strings.TrimSpace(entry.Path) == "" {
			return fmt.Errorf("%s.path is required", field)
		}
		normalizedPath, err := core.NormalizeUserPath(entry.Path)
		if err != nil {
			return fmt.Errorf("%s.path is invalid: %w", field, err)
		}
		if normalizedPath == "" {
			return fmt.Errorf("%s.path is required", field)
		}
		cfg.UserPaths[pathIdx].Path = normalizedPath
		if err := validateModelAccessEntry(entry.AllowedModels, field, "user_path", normalizedPath, seen); err != nil {
			return err
		}
	}
	for labelIdx, entry := range cfg.Labels {
		field := fmt.Sprintf("model_access.labels[%d]", labelIdx)
		label := strings.TrimSpace(entry.Label)
		if label == "" {
			return fmt.Errorf("%s.label is required", field)
		}
		cfg.Labels[labelIdx].Label = label
		if err := validateModelAccessEntry(entry.AllowedModels, field, "label", label, seen); err != nil {
			return err
		}
	}
	return nil
}

// validateModelAccessEntry validates the allow-list of one policy subject,
// rejecting a subject declared twice.
func validateModelAccessEntry(allowedModels []string, field, scope, subject string, seen map[string]struct{}) error {
	if len(allowedModels) == 0 {
		return fmt.Errorf("%s.allowed_models must name at least one model", field)
	}
	for modelIdx, model := range allowedModels {
		model = strings.TrimSpace(model)
		if model == "" {
			return fmt.Errorf("%s.allowed_models[%d] must not be empty", field, modelIdx)
		}
		if strings.HasPrefix(model, "/") || strings.HasSuffix(model, "/") {
			return fmt.Errorf("%s.allowed_models[%d] must not start or end with a slash", field, modelIdx)
		}
	}
	key := scope + "\x00" + subject
	if _, ok := seen[key]; ok {
		return fmt.Errorf("duplicate model access policy for %s %s", scope, subject)
	}
	seen[key] = struct{}{}
	return nil
}
