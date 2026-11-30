package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/stainless-api/mcp-front/internal/auth"
	"github.com/stainless-api/mcp-front/internal/config"
	jsonwriter "github.com/stainless-api/mcp-front/internal/json"
	"github.com/stainless-api/mcp-front/internal/log"
	"github.com/stainless-api/mcp-front/internal/oauth"
	"github.com/stainless-api/mcp-front/internal/storage"
)

// ServiceAuthHandlers handles OAuth flows for external services
type ServiceAuthHandlers struct {
	oauthClient   *auth.ServiceOAuthClient
	mcpServers    map[string]*config.MCPClientConfig
	storage       storage.Storage
	tokenListener UserTokenListener
}

// NewServiceAuthHandlers creates new service auth handlers
func NewServiceAuthHandlers(oauthClient *auth.ServiceOAuthClient, mcpServers map[string]*config.MCPClientConfig, storage storage.Storage, tokenListener UserTokenListener) *ServiceAuthHandlers {
	return &ServiceAuthHandlers{
		oauthClient:   oauthClient,
		mcpServers:    mcpServers,
		storage:       storage,
		tokenListener: tokenListener,
	}
}

// ConnectHandler initiates OAuth flow for a service
func (h *ServiceAuthHandlers) ConnectHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonwriter.WriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		return
	}

	// Get authenticated user
	userEmail, ok := oauth.GetUserFromContext(r.Context())
	if !ok {
		jsonwriter.WriteUnauthorized(w, "Authentication required")
		return
	}

	// Get service name from query
	serviceName := r.URL.Query().Get("service")
	if serviceName == "" {
		jsonwriter.WriteBadRequest(w, "Service name is required")
		return
	}

	// Validate service exists and supports OAuth
	serviceConfig, exists := h.mcpServers[serviceName]
	if !exists {
		jsonwriter.WriteNotFound(w, "Service not found")
		return
	}

	if !serviceConfig.RequiresUserToken ||
		serviceConfig.UserAuthentication == nil ||
		serviceConfig.UserAuthentication.Type != config.UserAuthTypeOAuth {
		jsonwriter.WriteBadRequest(w, "Service does not support OAuth")
		return
	}

	// Capture return URL so user returns to the page they started from
	returnURL := r.URL.Query().Get("return")

	// Start OAuth flow - service OAuth always returns to interstitial page
	authURL, err := h.oauthClient.StartOAuthFlow(
		r.Context(),
		userEmail,
		serviceName,
		returnURL,
		serviceConfig,
	)
	if err != nil {
		log.LogErrorWithFields("oauth_handlers", "Failed to start OAuth flow", map[string]any{
			"service": serviceName,
			"user":    userEmail,
			"error":   err.Error(),
		})
		jsonwriter.WriteInternalServerError(w, "Failed to start OAuth flow")
		return
	}

	// Redirect to authorization URL
	http.Redirect(w, r, authURL, http.StatusFound)
}

// CallbackHandler handles OAuth callbacks from services
func (h *ServiceAuthHandlers) CallbackHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonwriter.WriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		return
	}

	serviceName := r.PathValue("service")
	if serviceName == "" {
		jsonwriter.WriteBadRequest(w, "Service name is required")
		return
	}

	// Get authorization code and state
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	errorParam := r.URL.Query().Get("error")

	if errorParam != "" {
		errorDesc := r.URL.Query().Get("error_description")
		log.LogWarnWithFields("oauth_handlers", "OAuth error from provider", map[string]any{
			"service":     serviceName,
			"error":       errorParam,
			"description": errorDesc,
		})
		redirectToReturnURL(w, r, h.returnURLFromState(state), getUserFriendlyOAuthError(errorParam, errorDesc), "error")
		return
	}

	if code == "" || state == "" {
		jsonwriter.WriteBadRequest(w, "Missing code or state parameter")
		return
	}

	// Validate service configuration
	serviceConfig, exists := h.mcpServers[serviceName]
	if !exists {
		jsonwriter.WriteNotFound(w, "Service not found")
		return
	}

	// Handle callback
	result, err := h.oauthClient.HandleCallback(
		r.Context(),
		serviceName,
		code,
		state,
		serviceConfig,
	)
	if err != nil {
		log.LogErrorWithFields("oauth_handlers", "Failed to handle OAuth callback", map[string]any{
			"service": serviceName,
			"error":   err.Error(),
		})

		message := "Failed to complete OAuth authorization"
		if strings.Contains(err.Error(), "invalid or expired state") {
			message = "OAuth session expired. Please try again"
		}
		redirectToReturnURL(w, r, h.returnURLFromState(state), message, "error")
		return
	}

	h.tokenListener.UserTokenChanged(result.UserEmail, serviceName)

	// Log successful connection
	log.LogInfoWithFields("oauth_handlers", "OAuth connection successful", map[string]any{
		"service": serviceName,
		"user":    result.UserEmail,
	})

	// Display name for success message
	displayName := serviceName
	if serviceConfig.UserAuthentication != nil && serviceConfig.UserAuthentication.DisplayName != "" {
		displayName = serviceConfig.UserAuthentication.DisplayName
	}

	redirectToReturnURL(w, r, result.ReturnURL, fmt.Sprintf("Successfully connected to %s", displayName), "success")
}

// A provider that reports an error may omit the state, and with it the page the
// user connected from.
func (h *ServiceAuthHandlers) returnURLFromState(state string) string {
	if state == "" {
		return ""
	}
	stateData, err := h.oauthClient.VerifyState(state)
	if err != nil {
		return ""
	}
	return stateData.ReturnURL
}

// redirectToReturnURL sends the user back to returnURL, or to /my/tokens when it
// is not a safe relative path, with a message both pages render.
func redirectToReturnURL(w http.ResponseWriter, r *http.Request, returnURL, message, messageType string) {
	target := "/my/tokens"
	if isValidReturnURL(returnURL) {
		target = returnURL
	}

	u, _ := url.Parse(target)
	q := u.Query()
	q.Set("message", message)
	q.Set("type", messageType)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// getUserFriendlyOAuthError converts OAuth error codes to user-friendly messages
func getUserFriendlyOAuthError(errorCode, errorDescription string) string {
	switch errorCode {
	case "access_denied":
		return "You cancelled the authorization. You can try again if this was a mistake."
	case "invalid_request":
		return "OAuth request was invalid. Please contact support if this persists."
	case "unauthorized_client":
		return "The application is not authorized. Please contact support."
	case "unsupported_response_type":
		return "OAuth configuration error. Please contact support."
	case "invalid_scope":
		return "Requested permissions are not available. Please contact support."
	case "server_error":
		if errorDescription != "" {
			return fmt.Sprintf("OAuth provider error: %s", errorDescription)
		}
		return "The service OAuth server encountered an error. Please try again later."
	case "temporarily_unavailable":
		return "The service is temporarily unavailable. Please try again in a few minutes."
	default:
		if errorDescription != "" {
			return fmt.Sprintf("OAuth authorization failed: %s", errorDescription)
		}
		return fmt.Sprintf("OAuth authorization failed: %s", errorCode)
	}
}

// DisconnectHandler revokes OAuth access for a service
func (h *ServiceAuthHandlers) DisconnectHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonwriter.WriteError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
		return
	}

	// Get authenticated user
	userEmail, ok := oauth.GetUserFromContext(r.Context())
	if !ok {
		jsonwriter.WriteUnauthorized(w, "Authentication required")
		return
	}

	// Parse form
	if err := r.ParseForm(); err != nil {
		jsonwriter.WriteBadRequest(w, "Bad request")
		return
	}

	serviceName := r.FormValue("service")
	if serviceName == "" {
		jsonwriter.WriteBadRequest(w, "Service name is required")
		return
	}

	// Note: We don't validate CSRF for disconnect as it's less critical
	// and the user is already authenticated

	// Delete the token
	if err := h.storage.DeleteUserToken(r.Context(), userEmail, serviceName); err != nil {
		log.LogErrorWithFields("oauth_handlers", "Failed to delete OAuth token", map[string]any{
			"service": serviceName,
			"user":    userEmail,
			"error":   err.Error(),
		})
		jsonwriter.WriteInternalServerError(w, "Failed to disconnect")
		return
	}
	h.tokenListener.UserTokenChanged(userEmail, serviceName)

	log.LogInfoWithFields("oauth_handlers", "OAuth disconnection successful", map[string]any{
		"service": serviceName,
		"user":    userEmail,
	})

	// Get display name
	displayName := serviceName
	if serviceConfig, exists := h.mcpServers[serviceName]; exists {
		if serviceConfig.UserAuthentication != nil && serviceConfig.UserAuthentication.DisplayName != "" {
			displayName = serviceConfig.UserAuthentication.DisplayName
		}
	}

	redirectWithMessage(w, r, fmt.Sprintf("Disconnected from %s", displayName), "success")
}

// isValidReturnURL checks that a return URL is a safe relative path (prevents open redirects)
func isValidReturnURL(u string) bool {
	return u != "" && strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//")
}
