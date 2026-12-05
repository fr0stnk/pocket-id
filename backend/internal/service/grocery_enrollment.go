package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/pocket-id/pocket-id/backend/internal/appconfig"
	"github.com/pocket-id/pocket-id/backend/internal/apperror"
	"github.com/pocket-id/pocket-id/backend/internal/model"
	"gorm.io/gorm"
)

var (
	groceryEnrollmentUUID     = regexp.MustCompile(`^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`)
	groceryEnrollmentUsername = regexp.MustCompile(`^grocery-[a-f0-9]{32}$`)
	groceryEnrollmentDigest   = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type GroceryEnrollmentExpiration struct {
	Subject     string `json:"subject"`
	Username    string `json:"username"`
	GroupID     string `json:"groupId"`
	EmailSHA256 string `json:"emailSha256"`
}

func (s *UserService) ExpireGroceryEnrollment(ctx context.Context, cfg *appconfig.AppConfigModel, enrollment GroceryEnrollmentExpiration) error {
	if !groceryEnrollmentUUID.MatchString(enrollment.Subject) || !groceryEnrollmentUUID.MatchString(enrollment.GroupID) ||
		!groceryEnrollmentUsername.MatchString(enrollment.Username) || !groceryEnrollmentDigest.MatchString(enrollment.EmailSHA256) {
		return apperror.InvalidRequestBody(nil)
	}
	if s.db.Dialector.Name() != "sqlite" {
		return apperror.New(apperror.CodeInternal, http.StatusServiceUnavailable, "Enrollment expiration requires SQLite")
	}
	err := s.deleteUser(ctx, cfg, enrollment.Subject, false, enrollment.lockAndVerify)
	if err != nil {
		var safe *apperror.Error
		if errors.As(err, &safe) {
			return safe
		}
		return apperror.New(apperror.CodeInternal, http.StatusServiceUnavailable, "Enrollment expiration is unavailable")
	}
	return nil
}

func (e GroceryEnrollmentExpiration) lockAndVerify(tx *gorm.DB) error {
	conflict := apperror.New(apperror.CodeForbidden, http.StatusConflict, "Enrollment is not eligible for expiration")
	var foreignKeys int
	if err := tx.Raw("PRAGMA foreign_keys").Scan(&foreignKeys).Error; err != nil {
		return err
	}
	if foreignKeys != 1 {
		return apperror.New(apperror.CodeInternal, http.StatusServiceUnavailable, "Enrollment expiration requires foreign keys")
	}

	// Acquire SQLite's write lock before reading account state. The WebAuthn write can
	// commit first, or it must wait until deletion commits and then find no user.
	result := tx.Exec(`UPDATE users SET email_verified=email_verified
		WHERE id=? AND username=? AND is_admin=false AND disabled=false AND ldap_id IS NULL AND email_verified=true
		AND NOT EXISTS (SELECT 1 FROM webauthn_credentials WHERE user_id=?)`, e.Subject, e.Username, e.Subject)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return conflict
	}

	var user model.User
	if err := tx.Preload("UserGroups").First(&user, "id = ?", e.Subject).Error; err != nil {
		return err
	}
	if user.Email == nil || len(user.UserGroups) != 1 || user.UserGroups[0].ID != e.GroupID {
		return conflict
	}
	digest := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(*user.Email))))
	if hex.EncodeToString(digest[:]) != e.EmailSHA256 {
		return conflict
	}
	return nil
}
