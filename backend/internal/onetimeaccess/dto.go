package onetimeaccess

import (
	"github.com/pocket-id/pocket-id/backend/internal/utils"
)

type tokenCreateDto struct {
	TTL               utils.JSONDuration `json:"ttl" binding:"ttl"`
	GroceryEnrollment bool               `json:"groceryEnrollment,omitempty"`
}

type emailAsUnauthenticatedUserDto struct {
	Email        string `json:"email" binding:"required,email" unorm:"nfc"`
	RedirectPath string `json:"redirectPath"`
}

type emailAsAdminDto struct {
	TTL utils.JSONDuration `json:"ttl" binding:"ttl"`
}

type tokenExchangeDto struct {
	Token string `json:"token"`
}
