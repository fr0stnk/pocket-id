package onetimeaccess

import (
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/pocket-id/pocket-id/backend/internal/appconfig"
	"github.com/pocket-id/pocket-id/backend/internal/apperror"
	"github.com/pocket-id/pocket-id/backend/internal/auditlogs"
	"github.com/pocket-id/pocket-id/backend/internal/authz"
	"github.com/pocket-id/pocket-id/backend/internal/dto"
	"github.com/pocket-id/pocket-id/backend/internal/httpserver"
	"github.com/pocket-id/pocket-id/backend/internal/model"
	"github.com/pocket-id/pocket-id/backend/internal/utils/cookie"
)

const defaultTokenDuration = 15 * time.Minute

type handler struct {
	service   *Service
	appConfig appconfig.AppConfigResolver
}

func newHandler(service *Service, appConfig appconfig.AppConfigResolver) *handler {
	return &handler{service: service, appConfig: appConfig}
}

// createTokenForUser godoc
// @Summary Create one-time access token for user (admin)
// @Description Generate a one-time access token for a specific user (admin only)
// @Tags Users
// @Param id path string true "User ID"
// @Param body body tokenCreateDto true "Token options"
// @Success 201 {object} object "{ \"token\": \"string\" }"
// @Router /api/users/{id}/one-time-access-token [post]
func (h *handler) createTokenForUser(c *gin.Context) error {
	var input tokenCreateDto
	err := httpserver.BindJSON(c, &input)
	if err != nil {
		return err
	}

	// Get the target user ID from the URL and apply the default expiration when no TTL is provided
	userID := c.Param("id")
	ttl := input.TTL.Duration
	if ttl <= 0 {
		ttl = defaultTokenDuration
	}
	if userID == "" {
		return apperror.MissingField("userId")
	}

	var token string
	if input.GroceryEnrollment {
		if authz.PrincipalFrom(c).Kind != authz.KindAPIKey {
			return apperror.ValidationMessage("Grocery enrollment requires the provisioning API")
		}
		token, err = h.service.CreateGroceryEnrollmentToken(c.Request.Context(), userID, ttl)
	} else {
		token, err = h.service.CreateToken(c.Request.Context(), userID, ttl)
	}
	if err != nil {
		return err
	}

	c.JSON(http.StatusCreated, struct {
		Token             string `json:"token"`
		GroceryEnrollment bool   `json:"groceryEnrollment,omitempty"`
	}{Token: token, GroceryEnrollment: input.GroceryEnrollment})
	return nil
}

// requestEmailAsUnauthenticatedUser godoc
// @Summary Request one-time access email
// @Description Request a one-time access email for unauthenticated users
// @Tags Users
// @Accept json
// @Produce json
// @Param body body emailAsUnauthenticatedUserDto true "Email request information"
// @Success 204 "No Content"
// @Router /api/one-time-access-email [post]
func (h *handler) requestEmailAsUnauthenticatedUser(c *gin.Context) error {
	dbConfig, err := h.appConfig.GetConfig(c.Request.Context())
	if err != nil {
		return fmt.Errorf("error loading app configuration: %w", err)
	}

	var input emailAsUnauthenticatedUserDto
	err = httpserver.BindJSON(c, &input)
	if err != nil {
		return err
	}

	deviceToken, err := h.service.RequestOneTimeAccessEmailAsUnauthenticatedUser(c.Request.Context(), dbConfig, input.Email, input.RedirectPath)
	if err != nil {
		return err
	}

	cookie.AddDeviceTokenCookie(c, deviceToken)
	c.Status(http.StatusNoContent)
	return nil
}

// requestEmailAsAdmin godoc
// @Summary Request one-time access email (admin)
// @Description Request a one-time access email for a specific user (admin only)
// @Tags Users
// @Accept json
// @Produce json
// @Param id path string true "User ID"
// @Param body body emailAsAdminDto true "Email request options"
// @Success 204 "No Content"
// @Router /api/users/{id}/one-time-access-email [post]
func (h *handler) requestEmailAsAdmin(c *gin.Context) error {
	dbConfig, err := h.appConfig.GetConfig(c.Request.Context())
	if err != nil {
		return fmt.Errorf("error loading app configuration: %w", err)
	}

	var input emailAsAdminDto
	err = httpserver.BindJSON(c, &input)
	if err != nil {
		return err
	}

	userID := c.Param("id")

	ttl := input.TTL.Duration
	if ttl <= 0 {
		ttl = defaultTokenDuration
	}
	err = h.service.RequestOneTimeAccessEmailAsAdmin(c.Request.Context(), dbConfig, userID, ttl)
	if err != nil {
		return err
	}

	c.Status(http.StatusNoContent)
	return nil
}

// exchangeToken godoc
// @Summary Exchange one-time access token
// @Description Exchange a one-time access token for a session token
// @Tags Users
// @Param body body tokenExchangeDto true "One-time access token"
// @Success 200 {object} dto.UserDto
// @Router /api/one-time-access-token [post]
func (h *handler) exchangeToken(c *gin.Context) error {
	var input tokenExchangeDto
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 256)
	if err := httpserver.BindJSON(c, &input); err != nil ||
		(len(input.Token) != shortTokenLength && len(input.Token) != longTokenLength) {
		return apperror.TokenInvalidOrExpired()
	}
	cfg, err := h.appConfig.GetConfig(c.Request.Context())
	if err != nil {
		return fmt.Errorf("error loading app configuration: %w", err)
	}

	deviceToken, _ := c.Cookie(cookie.DeviceTokenCookieName)
	browserToken, _ := c.Cookie(cookie.KnownBrowserCookieName)
	user, tokens, err := h.service.ExchangeToken(c.Request.Context(), cfg, input.Token, deviceToken, c.ClientIP(), c.Request.UserAgent(), browserToken)
	if err != nil {
		return err
	}

	var userDto dto.UserDto
	err = dto.MapStruct(user, &userDto)
	if err != nil {
		return err
	}

	maxAge := int(cfg.SessionDuration.AsDurationMinutes().Seconds())
	cookie.AddAccessTokenCookie(c, maxAge, tokens.AccessToken)
	if tokens.KnownBrowserToken != "" {
		cookie.AddKnownBrowserCookie(c, tokens.KnownBrowserToken, int(auditlogs.KnownBrowserLifetime.Seconds()))
	}

	c.JSON(http.StatusOK, struct {
		dto.UserDto
		GroceryEnrollment *model.GroceryEnrollmentHandoff `json:"groceryEnrollment,omitempty"`
	}{UserDto: userDto, GroceryEnrollment: tokens.GroceryEnrollment})
	return nil
}
