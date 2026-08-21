package server

import (
	"errors"
	"net/http"

	"github.com/labstack/echo/v5"

	"github.com/enterpilot/gomodel/internal/core"
	"github.com/enterpilot/gomodel/internal/modelaccess"
)

// ModelAccessChecker admits or rejects the routed model against configured
// model access policies. The check runs against an in-memory policy snapshot,
// so it takes no context.
type ModelAccessChecker interface {
	Check(subjects modelaccess.Subjects) error
}

// enforceModelAccess rejects the request when a model access policy covers it
// and the routed model is outside the allowed set. A request with no resolved
// route (batch submissions) has no model to restrict and passes.
func enforceModelAccess(c *echo.Context, checker ModelAccessChecker, route rateLimitRoute) error {
	if checker == nil || c == nil || c.Request() == nil || route.model == "" {
		return nil
	}
	ctx := c.Request().Context()
	userPath := core.UserPathFromContext(ctx)
	if userPath == "" {
		userPath = "/"
	}
	err := checker.Check(modelaccess.Subjects{
		UserPath: userPath,
		Labels:   core.RequestLabelsFromContext(ctx),
		Provider: route.provider,
		Model:    route.model,
	})
	if err != nil {
		return modelAccessCheckError(err)
	}
	return nil
}

func modelAccessCheckError(err error) error {
	var denied *modelaccess.DeniedError
	if errors.As(err, &denied) {
		message := denied.Error()
		if message == "" {
			message = "model access denied"
		}
		return core.NewInvalidRequestErrorWithStatus(http.StatusForbidden, message, denied).
			WithCode("model_access_denied")
	}
	return core.NewProviderError("modelaccess", http.StatusServiceUnavailable, "model access check failed", err).
		WithCode("model_access_check_failed")
}
