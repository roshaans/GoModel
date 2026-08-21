package admin

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/labstack/echo/v5"

	"github.com/enterpilot/gomodel/internal/core"
	"github.com/enterpilot/gomodel/internal/modelaccess"
)

// ListModelAccessPolicies handles GET /admin/model-access.
//
// @Summary      List model access policies
// @Tags         admin
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  modelAccessListResponse
// @Failure      401  {object}  core.GatewayError
// @Failure      503  {object}  core.GatewayError
// @Router       /admin/model-access [get]
func (h *Handler) ListModelAccessPolicies(c *echo.Context) error {
	if h.modelAccess == nil {
		return handleError(c, featureUnavailableError("model access feature is unavailable"))
	}
	return c.JSON(http.StatusOK, modelAccessListResponse{
		Policies: modelAccessPolicyResponses(h.modelAccess.Policies()),
	})
}

// UpsertModelAccessPolicy handles PUT /admin/model-access.
// @Summary      Create or update one model access policy
// @Tags         admin
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        policy  body      upsertModelAccessRequest  true  "Policy key and allowed models"
// @Success      200     {object}  modelAccessListResponse
// @Failure      400     {object}  core.GatewayError
// @Failure      401     {object}  core.GatewayError
// @Failure      503     {object}  core.GatewayError
// @Router       /admin/model-access [put]
func (h *Handler) UpsertModelAccessPolicy(c *echo.Context) error {
	if h.modelAccess == nil {
		return handleError(c, featureUnavailableError("model access feature is unavailable"))
	}
	var req upsertModelAccessRequest
	if err := c.Bind(&req); err != nil {
		return handleError(c, core.NewInvalidRequestError("invalid request body: "+err.Error(), err))
	}
	scope, subject, err := modelAccessRequestSubject(req.Scope, req.Subject, req.UserPath)
	if err != nil {
		return handleError(c, core.NewInvalidRequestError(err.Error(), err))
	}
	item, err := modelaccess.NormalizePolicy(modelaccess.Policy{
		Scope:         scope,
		Subject:       subject,
		AllowedModels: req.AllowedModels,
		Source:        modelaccess.SourceManual,
	})
	if err != nil {
		return handleError(c, core.NewInvalidRequestError(err.Error(), err))
	}
	if err := h.modelAccess.UpsertPolicies(c.Request().Context(), []modelaccess.Policy{item}); err != nil {
		return handleError(c, modelAccessServiceError("failed to save model access policy", err))
	}
	return h.ListModelAccessPolicies(c)
}

// DeleteModelAccessPolicy handles DELETE /admin/model-access.
// @Summary      Delete one model access policy
// @Tags         admin
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        policy  body      deleteModelAccessRequest  true  "Policy key"
// @Success      200     {object}  modelAccessListResponse
// @Failure      400     {object}  core.GatewayError
// @Failure      401     {object}  core.GatewayError
// @Failure      503     {object}  core.GatewayError
// @Router       /admin/model-access [delete]
func (h *Handler) DeleteModelAccessPolicy(c *echo.Context) error {
	if h.modelAccess == nil {
		return handleError(c, featureUnavailableError("model access feature is unavailable"))
	}
	var req deleteModelAccessRequest
	if err := c.Bind(&req); err != nil {
		return handleError(c, core.NewInvalidRequestError("invalid request body: "+err.Error(), err))
	}
	scope, subject, err := modelAccessRequestSubject(req.Scope, req.Subject, req.UserPath)
	if err != nil {
		return handleError(c, core.NewInvalidRequestError(err.Error(), err))
	}
	if err := h.modelAccess.DeletePolicy(c.Request().Context(), scope, subject); err != nil {
		return handleError(c, modelAccessServiceError("failed to delete model access policy", err))
	}
	return h.ListModelAccessPolicies(c)
}

type modelAccessListResponse struct {
	Policies []modelAccessPolicyResponse `json:"policies"`
}

type modelAccessPolicyResponse struct {
	Scope         string    `json:"scope"`
	Subject       string    `json:"subject"`
	UserPath      string    `json:"user_path,omitempty"`
	AllowedModels []string  `json:"allowed_models"`
	Source        string    `json:"source,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type upsertModelAccessRequest struct {
	Scope         string   `json:"scope"`
	Subject       string   `json:"subject"`
	UserPath      string   `json:"user_path"`
	AllowedModels []string `json:"allowed_models"`
}

type deleteModelAccessRequest struct {
	Scope    string `json:"scope"`
	Subject  string `json:"subject"`
	UserPath string `json:"user_path"`
}

func modelAccessPolicyResponses(policies []modelaccess.Policy) []modelAccessPolicyResponse {
	if len(policies) == 0 {
		return []modelAccessPolicyResponse{}
	}
	responses := make([]modelAccessPolicyResponse, 0, len(policies))
	for _, item := range policies {
		response := modelAccessPolicyResponse{
			Scope:         string(item.Scope),
			Subject:       item.Subject,
			AllowedModels: item.AllowedModels,
			Source:        item.Source,
			CreatedAt:     item.CreatedAt,
			UpdatedAt:     item.UpdatedAt,
		}
		// Convenience duplicate: user-path policies keep the natural spelling.
		if item.Scope == modelaccess.ScopeUserPath {
			response.UserPath = item.Subject
		}
		responses = append(responses, response)
	}
	return responses
}

// modelAccessRequestSubject resolves which policy a request names. The subject
// may arrive as `subject` (any scope) or as `user_path` (the natural spelling
// for user-path policies); scope defaults to user_path.
func modelAccessRequestSubject(rawScope, rawSubject, rawUserPath string) (modelaccess.Scope, string, error) {
	scope, err := modelaccess.NormalizeScope(rawScope)
	if err != nil {
		return "", "", err
	}
	rawSubject = strings.TrimSpace(rawSubject)
	// user_path only names user-path policies; naming it on a label policy is
	// an authoring mistake that silently dropping a field would mask.
	if scope != modelaccess.ScopeUserPath && strings.TrimSpace(rawUserPath) != "" {
		if rawSubject == "" {
			return "", "", errors.New("subject is required for label policies; user_path only names user-path policies")
		}
		return "", "", errors.New("user_path must not be set alongside subject for label policies")
	}
	if rawSubject == "" {
		rawSubject = rawUserPath
	}
	subject, err := modelaccess.NormalizeSubject(scope, rawSubject)
	if err != nil {
		return "", "", err
	}
	return scope, subject, nil
}
