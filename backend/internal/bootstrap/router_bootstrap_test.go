package bootstrap

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/pocket-id/pocket-id/backend/internal/apperror"
	"github.com/pocket-id/pocket-id/backend/internal/common"
	"github.com/pocket-id/pocket-id/backend/internal/geolite"
	"github.com/pocket-id/pocket-id/backend/internal/iplocation"
	"github.com/pocket-id/pocket-id/backend/internal/middleware"
	"github.com/stretchr/testify/require"
)

func TestCloudflareLocationMiddlewareOnlyWhenEnabled(t *testing.T) {
	previousConfig := common.EnvConfig
	t.Cleanup(func() { common.EnvConfig = previousConfig })
	gin.SetMode(gin.TestMode)

	for _, enabled := range []bool{false, true} {
		name := "disabled"
		if enabled {
			name = "enabled"
		}
		t.Run(name, func(t *testing.T) {
			common.EnvConfig.CloudflareLocationHeaders = enabled
			locator, geoLiteModule, err := initIPLocationResolver(t.Context(), nil, &common.EnvConfigSchema{
				GeoLiteDBPath:             filepath.Join(t.TempDir(), "missing.mmdb"),
				CloudflareLocationHeaders: enabled,
			})
			require.NoError(t, err)
			if enabled {
				require.IsType(t, iplocation.NewCloudflareResolver(), locator)
				require.Nil(t, geoLiteModule)
			} else {
				require.IsType(t, &geolite.Module{}, locator)
				require.Same(t, geoLiteModule, locator)
			}

			// Exercise the real global middleware with a Cloudflare client IP instead of the proxy's IP
			router := gin.New()
			router.TrustedPlatform = "CF-Connecting-IP"
			registerGlobalMiddleware(router)
			router.GET("/api/test", func(c *gin.Context) {
				country, city, err := locator.GetLocationByIP(c.Request.Context(), c.ClientIP())
				require.NoError(t, err)
				c.JSON(http.StatusOK, gin.H{"ip": c.ClientIP(), "country": country, "city": city})
			})
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/test", nil)
			request.RemoteAddr = "192.168.1.1:1234"
			request.Header.Set("cf-connecting-ip", "81.2.69.142")
			request.Header.Set("cf-ipcountry", "CH")
			request.Header.Set("cf-ipcity", "Zürich")
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)
			require.Equal(t, http.StatusOK, recorder.Code)

			var location map[string]string
			require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &location))
			require.Equal(t, "81.2.69.142", location["ip"])
			if enabled {
				require.Equal(t, "Switzerland", location["country"])
				require.Equal(t, "Zürich", location["city"])
			} else {
				require.Empty(t, location["country"])
				require.Empty(t, location["city"])
			}
		})
	}
}

func TestRequestLoggerUsesStructuredErrorMetadata(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var output bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() {
		slog.SetDefault(previousLogger)
	})

	router := gin.New()
	initLogger(router)
	router.Use(middleware.NewErrorHandlerMiddleware().Add())
	router.GET("/api/users/me", func(c *gin.Context) {
		_ = c.Error(apperror.NotSignedIn())
		c.Abort()
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/users/me", nil)
	router.ServeHTTP(recorder, request)

	var body struct {
		RequestID string `json:"request_id"`
	}
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &body))
	require.NotEmpty(t, body.RequestID)

	logLine := output.String()
	require.Contains(t, logLine, "level=INFO")
	require.Contains(t, logLine, `msg="HTTP request completed"`)
	require.Contains(t, logLine, "request_id="+body.RequestID)
	require.Contains(t, logLine, "error_code=not_signed_in")
	require.Contains(t, logLine, "status=401")
	require.NotContains(t, logLine, "Request with errors")
	require.NotContains(t, logLine, "Error #01")
}

func TestRequestLoggerKeepsRateLimitsAtWarningLevel(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var output bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() {
		slog.SetDefault(previousLogger)
	})

	router := gin.New()
	initLogger(router)
	router.Use(middleware.NewErrorHandlerMiddleware().Add())
	router.GET("/api/limited", func(c *gin.Context) {
		_ = c.Error(apperror.TooManyRequests())
		c.Abort()
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/limited", nil)
	router.ServeHTTP(recorder, request)

	require.Equal(t, http.StatusTooManyRequests, recorder.Code)
	require.Contains(t, output.String(), "level=WARN")
	require.Contains(t, output.String(), "error_code=rate_limited")
}

func TestRequestLoggerRespectsConfiguredMinimumLevel(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var output bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{
		Level: slog.LevelWarn,
	})))
	t.Cleanup(func() {
		slog.SetDefault(previousLogger)
	})

	router := gin.New()
	initLogger(router)
	router.GET("/api/status", func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/status", nil)
	router.ServeHTTP(recorder, request)

	require.Equal(t, http.StatusNoContent, recorder.Code)
	require.Empty(t, output.String())
}

func TestRequestLoggerLogsAtConfiguredMinimumLevel(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var output bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))
	t.Cleanup(func() {
		slog.SetDefault(previousLogger)
	})

	router := gin.New()
	initLogger(router)
	router.GET("/api/status", func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})

	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/status", nil)
	router.ServeHTTP(recorder, request)

	require.Equal(t, http.StatusNoContent, recorder.Code)
	require.Contains(t, output.String(), "level=INFO")
}

func TestNewCertProviderSupportsInlineCertificateData(t *testing.T) {
	certPEM, keyPEM := newTestTLSKeyPair(t, 1)

	provider, err := newCertProvider(certPEM, keyPEM, "", "")
	require.NoError(t, err)
	require.Empty(t, provider.certFile)
	require.Empty(t, provider.keyFile)
	require.True(t, certProviderHasSerial(provider, 1))

	watcher, err := startCertWatcher(t.Context(), provider)
	require.NoError(t, err)
	require.Nil(t, watcher)
}

func TestCertProviderReloadsAfterRepeatedAtomicReplacement(t *testing.T) {
	tempDir := t.TempDir()
	certFile := filepath.Join(tempDir, "cert.pem")
	keyFile := filepath.Join(tempDir, "key.pem")
	writeTestTLSKeyPair(t, certFile, keyFile, 1)

	provider, err := newCertProvider("", "", certFile, keyFile)
	require.NoError(t, err)
	require.True(t, certProviderHasSerial(provider, 1))

	ctx, cancel := context.WithCancel(t.Context())
	watcher, err := startCertWatcher(ctx, provider)
	require.NoError(t, err)
	t.Cleanup(func() {
		cancel()
		closeCertWatcher(watcher)
	})

	for serial := int64(2); serial <= 3; serial++ {
		replaceTestTLSKeyPair(t, certFile, keyFile, serial)
		require.Eventually(t, func() bool {
			return certProviderHasSerial(provider, serial)
		}, 5*time.Second, 50*time.Millisecond)
	}
}

func replaceTestTLSKeyPair(t *testing.T, certFile, keyFile string, serial int64) {
	t.Helper()

	replacementCertFile := certFile + ".new"
	replacementKeyFile := keyFile + ".new"
	writeTestTLSKeyPair(t, replacementCertFile, replacementKeyFile, serial)
	require.NoError(t, os.Rename(replacementCertFile, certFile))
	require.NoError(t, os.Rename(replacementKeyFile, keyFile))
}

func writeTestTLSKeyPair(t *testing.T, certFile, keyFile string, serial int64) {
	t.Helper()

	certPEM, keyPEM := newTestTLSKeyPair(t, serial)
	require.NoError(t, os.WriteFile(certFile, []byte(certPEM), 0600))
	require.NoError(t, os.WriteFile(keyFile, []byte(keyPEM), 0600))
}

func newTestTLSKeyPair(t *testing.T, serial int64) (string, string) {
	t.Helper()

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)

	keyDER, err := x509.MarshalECPrivateKey(privateKey)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certPEM), string(keyPEM)
}

func certProviderHasSerial(provider *tlsCertProvider, serial int64) bool {
	cert, err := provider.GetCertificate(nil)
	if err != nil || cert == nil || len(cert.Certificate) == 0 {
		return false
	}

	parsedCert, err := x509.ParseCertificate(cert.Certificate[0])
	return err == nil && parsedCert.SerialNumber.Cmp(big.NewInt(serial)) == 0
}

func TestOneTimeCodeRequestLogsHaveOnlySafeRouteMetadata(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	code := fmt.Sprintf("%012x", time.Now().UnixNano())[:12]
	router := gin.New()
	initLogger(router)
	for _, status := range []int{200, 401, 429, 500} {
		output.Reset()
		capturedStatus := status
		handler := gin.New()
		initLogger(handler)
		handler.POST("/api/one-time-access-token", func(c *gin.Context) { c.Status(capturedStatus) })
		request := httptest.NewRequest(http.MethodPost, "/api/one-time-access-token", strings.NewReader(code))
		request.Header.Set("Referer", "https://id.example.test/lc/"+code)
		request.Header.Set("User-Agent", code)
		recorder := httptest.NewRecorder()
		newHTTPServer(handler, nil).Handler.ServeHTTP(recorder, request)
		require.Equal(t, status, recorder.Code)
		require.Contains(t, output.String(), "route=one_time_code_exchange")
		require.Contains(t, output.String(), fmt.Sprintf("status=%d", status))
		require.NotContains(t, output.String(), code)
	}
	for route, status := range map[string]int{
		"/api/one-time-access-token/" + code:      http.StatusGone,
		"/lc/" + code:                             http.StatusGone,
		"/login/alternative/code?code=" + code:    http.StatusBadRequest,
		"/api/one-time-access-token?code=" + code: http.StatusBadRequest,
	} {
		output.Reset()
		recorder := httptest.NewRecorder()
		newHTTPServer(router, nil).Handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, route, nil))
		require.Equal(t, status, recorder.Code)
		require.Contains(t, output.String(), "route=one_time_code_url_rejected")
		require.NotContains(t, output.String()+recorder.Body.String(), code)
	}
}

func TestOIDCHTTPLogsUseFixedRoutesAndOmitParameters(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var output bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	router := gin.New()
	initLogger(router)
	for _, tc := range []struct {
		method, path, route string
		status              int
	}{
		{http.MethodGet, "/authorize", "oidc_authorize", http.StatusFound},
		{http.MethodPost, "/authorize", "oidc_authorize", http.StatusTooManyRequests},
		{http.MethodGet, "/interaction/error", "oidc_interaction", http.StatusBadRequest},
		{http.MethodGet, "/account/callback", "oidc_callback", http.StatusUnauthorized},
		{http.MethodPost, "/api/oidc/interactions/:id/complete", "oidc_api", http.StatusBadGateway},
		{http.MethodPost, "/api/oidc/token", "oidc_api", http.StatusInternalServerError},
		{http.MethodPost, "/api/one-time-access-token", "one_time_code_exchange", http.StatusUnauthorized},
		{http.MethodPost, "/api/users/expire-grocery-enrollment", "grocery_enrollment_expiration", http.StatusServiceUnavailable},
	} {
		const marker = "isolated-request-marker"
		router.Handle(tc.method, tc.path, func(c *gin.Context) {
			c.Header("Location", "/callback?state="+marker)
			c.Status(tc.status)
		})
		request := httptest.NewRequestWithContext(t.Context(), tc.method,
			strings.ReplaceAll(tc.path, ":id", marker)+"?state="+marker+"&code="+marker, strings.NewReader(marker))
		request.Header.Set("Referer", "https://example.test/authorize?state="+marker)
		request.Header.Set("User-Agent", marker)
		response := httptest.NewRecorder()
		output.Reset()
		router.ServeHTTP(response, request)
		require.Equal(t, tc.status, response.Code)
		require.False(t, shouldTraceRequest(request))
		require.NotContains(t, output.String(), marker)
		var entry map[string]any
		require.NoError(t, json.Unmarshal(output.Bytes(), &entry))
		require.Equal(t, tc.route, entry["route"])
		require.Equal(t, float64(tc.status), entry["status"])
		require.Contains(t, entry, "latency")
		for _, field := range []string{"query", "path", "referer", "headers", "ip", "user_agent"} {
			require.NotContains(t, entry, field)
		}
	}
	require.True(t, shouldTraceRequest(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/users", nil)))
}
