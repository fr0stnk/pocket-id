package model

type GroceryEnrollmentHandoff struct {
	ClientID string `json:"clientId"`
	Callback string `json:"callback"`
}

// LoginTokens carries the separate authentication and browser recognition cookies
type LoginTokens struct {
	AccessToken       string
	KnownBrowserToken string
	GroceryEnrollment *GroceryEnrollmentHandoff
}
