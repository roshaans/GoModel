package config

import (
	"strings"
	"testing"
)

func TestValidateModelAccessConfig(t *testing.T) {
	tests := []struct {
		name    string
		cfg     ModelAccessConfig
		wantErr string
	}{
		{
			name: "empty config is valid",
		},
		{
			name: "valid user path and label entries",
			cfg: ModelAccessConfig{
				UserPaths: []ModelAccessUserPathConfig{
					{Path: "/teams/alpha", AllowedModels: []string{"bedrock/us.anthropic.claude-haiku-4-5-20251001-v1:0"}},
				},
				Labels: []ModelAccessLabelConfig{
					{Label: "batch-workers", AllowedModels: []string{"gpt-4o"}},
				},
			},
		},
		{
			name: "missing path is rejected",
			cfg: ModelAccessConfig{
				UserPaths: []ModelAccessUserPathConfig{{AllowedModels: []string{"gpt-4o"}}},
			},
			wantErr: "path is required",
		},
		{
			name: "missing label is rejected",
			cfg: ModelAccessConfig{
				Labels: []ModelAccessLabelConfig{{AllowedModels: []string{"gpt-4o"}}},
			},
			wantErr: "label is required",
		},
		{
			name: "empty allow list is rejected",
			cfg: ModelAccessConfig{
				UserPaths: []ModelAccessUserPathConfig{{Path: "/teams/alpha"}},
			},
			wantErr: "allowed_models must name at least one model",
		},
		{
			name: "blank allow list entry is rejected",
			cfg: ModelAccessConfig{
				UserPaths: []ModelAccessUserPathConfig{{Path: "/teams/alpha", AllowedModels: []string{" "}}},
			},
			wantErr: "must not be empty",
		},
		{
			name: "duplicate subject is rejected",
			cfg: ModelAccessConfig{
				UserPaths: []ModelAccessUserPathConfig{
					{Path: "/teams/alpha", AllowedModels: []string{"gpt-4o"}},
					{Path: "/teams/alpha", AllowedModels: []string{"gpt-4o-mini"}},
				},
			},
			wantErr: "duplicate model access policy",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateModelAccessConfig(&tt.cfg)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("validateModelAccessConfig() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("validateModelAccessConfig() = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestValidateModelAccessConfigNormalizesPaths(t *testing.T) {
	cfg := ModelAccessConfig{
		UserPaths: []ModelAccessUserPathConfig{
			{Path: "/teams/alpha/", AllowedModels: []string{"gpt-4o"}},
		},
	}
	if err := validateModelAccessConfig(&cfg); err != nil {
		t.Fatalf("validateModelAccessConfig() = %v, want nil", err)
	}
	if cfg.UserPaths[0].Path != "/teams/alpha" {
		t.Fatalf("path = %q, want the trailing slash normalized away", cfg.UserPaths[0].Path)
	}
}
