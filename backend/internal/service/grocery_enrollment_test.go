//go:build unit

package service

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"uuid"

	"github.com/pocket-id/pocket-id/backend/internal/appconfig"
	"github.com/pocket-id/pocket-id/backend/internal/apperror"
	"github.com/pocket-id/pocket-id/backend/internal/dto"
	"github.com/pocket-id/pocket-id/backend/internal/model"
	"github.com/pocket-id/pocket-id/backend/internal/storage"
	"github.com/pocket-id/pocket-id/backend/internal/utils"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestGroceryEnrollmentExpiration(t *testing.T) {
	db := openImportTestDB(t, filepath.Join(t.TempDir(), "pocket-id.db"), nil)
	t.Cleanup(func() { closeImportTestDB(db) })
	sqlDB, err := db.DB()
	require.NoError(t, err)
	require.NoError(t, utils.MigrateDatabase(t.Context(), sqlDB))
	files, err := storage.NewDatabaseStorage(db)
	require.NoError(t, err)
	service := &UserService{db: db, fileStorage: files}
	config := &appconfig.AppConfigModel{}
	groupService := NewUserGroupService(db, nil, nil)
	group, err := groupService.Create(t.Context(), dto.UserGroupCreateDto{Name: "grocery-enrollment"})
	require.NoError(t, err)
	enrollment := func(t *testing.T) GroceryEnrollmentExpiration {
		t.Helper()
		id := uuid.NewV4().String()
		username := "grocery-" + strings.ReplaceAll(id, "-", "")
		email := id + "@example.test"
		_, err := service.CreateUser(t.Context(), config, dto.UserCreateDto{
			ID: id, Username: username, Email: &email, EmailVerified: true, UserGroupIds: []string{group.ID},
		})
		require.NoError(t, err)
		return GroceryEnrollmentExpiration{id, username, group.ID, fmt.Sprintf("%x", sha256.Sum256([]byte(email)))}
	}
	insertPasskey := func(tx *gorm.DB, subject string) error {
		return tx.Create(&model.WebauthnCredential{
			Name: "fixture", UserID: subject, CredentialID: []byte(subject), PublicKey: []byte{1},
		}).Error
	}
	remainingPasskeys := func(t *testing.T, subject string, count int64) {
		t.Helper()
		var actual int64
		require.NoError(t, db.Model(&model.WebauthnCredential{}).Where("user_id=?", subject).Count(&actual).Error)
		require.Equal(t, count, actual)
	}
	requireConflict := func(t *testing.T, err error) {
		t.Helper()
		var apiError *apperror.Error
		require.ErrorAs(t, err, &apiError)
		require.Equal(t, http.StatusConflict, apiError.HTTPStatus())
	}

	t.Run("preserves mismatched email, group and administrator", func(t *testing.T) {
		record := enrollment(t)
		wrongEmail := record
		wrongEmail.EmailSHA256 = strings.Repeat("a", 64)
		requireConflict(t, service.ExpireGroceryEnrollment(t.Context(), config, wrongEmail))
		wrongGroup := record
		wrongGroup.GroupID = uuid.NewV4().String()
		requireConflict(t, service.ExpireGroceryEnrollment(t.Context(), config, wrongGroup))
		require.NoError(t, db.Model(&model.User{}).Where("id=?", record.Subject).Update("is_admin", true).Error)
		requireConflict(t, service.ExpireGroceryEnrollment(t.Context(), config, record))
		_, err := service.GetUser(t.Context(), record.Subject)
		require.NoError(t, err)
	})

	t.Run("passkey writer that commits first protects the account", func(t *testing.T) {
		record := enrollment(t)
		writer := db.Begin()
		require.NoError(t, writer.Error)
		defer writer.Rollback()
		require.NoError(t, insertPasskey(writer, record.Subject))
		result := make(chan error, 1)
		go func() { result <- service.ExpireGroceryEnrollment(t.Context(), config, record) }()
		require.NoError(t, writer.Commit().Error)
		requireConflict(t, <-result)
		_, err := service.GetUser(t.Context(), record.Subject)
		require.NoError(t, err)
		remainingPasskeys(t, record.Subject, 1)
	})

	t.Run("delete that obtains the write lock first prevents an orphaned passkey", func(t *testing.T) {
		record := enrollment(t)
		guarded := make(chan error, 1)
		release := make(chan struct{})
		deleted := make(chan error, 1)
		guard := func(tx *gorm.DB) error {
			err := record.lockAndVerify(tx)
			guarded <- err
			<-release
			return err
		}
		go func() { deleted <- service.deleteUser(t.Context(), config, record.Subject, false, guard) }()
		guardResult := <-guarded
		passkey := make(chan error, 1)
		go func() { passkey <- insertPasskey(db, record.Subject) }()
		close(release)
		require.NoError(t, guardResult)
		require.NoError(t, <-deleted)
		require.ErrorIs(t, <-passkey, gorm.ErrForeignKeyViolated)
		remainingPasskeys(t, record.Subject, 0)
		_, err := service.GetUser(t.Context(), record.Subject)
		require.True(t, apperror.IsCode(err, apperror.CodeUserNotFound))
	})
}
