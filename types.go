package identity

import (
	"fmt"
	"net/http"
	"time"
)

// Config configures a TrustPort Identity OAuth2/OIDC client.
type Config struct {
	// Issuer is the base URL of the TrustPort Identity provider (e.g. "https://auth.trustportidentity.com").
	Issuer string
	// ClientID is the registered OAuth2 client identifier.
	ClientID string
	// ClientSecret is optional for public PKCE clients, required for confidential clients.
	ClientSecret string
	// RedirectURI is the default callback URL registered for this client.
	RedirectURI string
	// Scopes defaults to ["openid", "profile", "email"] when empty.
	Scopes []string
	// HTTPClient is optional; defaults to a 15s timeout client.
	HTTPClient *http.Client
	// JWKSCacheTTL is optional; defaults to 1 hour.
	JWKSCacheTTL time.Duration
}

// DiscoveryDocument represents the /.well-known/openid-configuration response.
type DiscoveryDocument struct {
	Issuer                           string   `json:"issuer"`
	AuthorizationEndpoint            string   `json:"authorization_endpoint"`
	TokenEndpoint                    string   `json:"token_endpoint"`
	UserInfoEndpoint                 string   `json:"userinfo_endpoint"`
	JWKSUri                          string   `json:"jwks_uri"`
	RevocationEndpoint               string   `json:"revocation_endpoint,omitempty"`
	IntrospectionEndpoint            string   `json:"introspection_endpoint,omitempty"`
	EndSessionEndpoint               string   `json:"end_session_endpoint,omitempty"`
	ResponseTypesSupported           []string `json:"response_types_supported,omitempty"`
	SubjectTypesSupported            []string `json:"subject_types_supported,omitempty"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported,omitempty"`
	CodeChallengeMethodsSupported    []string `json:"code_challenge_methods_supported,omitempty"`
}

// TokenResponse represents the /oauth/token response.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// Claims represents validated TrustPort Identity JWT claims (ID token or Access token).
type Claims struct {
	Subject       string         `json:"sub"`
	Issuer        string         `json:"iss"`
	Audience      Audience       `json:"aud,omitempty"`
	TenantID      string         `json:"tid,omitempty"`
	SessionID     string         `json:"sid,omitempty"`
	JTI           string         `json:"jti,omitempty"`
	Email         string         `json:"email,omitempty"`
	EmailVerified bool           `json:"email_verified,omitempty"`
	Name          string         `json:"name,omitempty"`
	GivenName     string         `json:"given_name,omitempty"`
	FamilyName    string         `json:"family_name,omitempty"`
	Picture       string         `json:"picture,omitempty"`
	Roles         []string       `json:"roles,omitempty"`
	Scope         string         `json:"scope,omitempty"`
	Nonce         string         `json:"nonce,omitempty"`
	AuthTime      int64          `json:"auth_time,omitempty"`
	IssuedAt      int64          `json:"iat,omitempty"`
	ExpiresAt     int64          `json:"exp,omitempty"`
	NotBefore     int64          `json:"nbf,omitempty"`
	Raw           map[string]any `json:"-"`
}

// Audience handles both string and []string JWT "aud" claims.
type Audience []string

// UnmarshalJSON implements json.Unmarshaler for string or []string audiences.
func (a *Audience) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	if len(data) > 0 && data[0] == '"' {
		var s string
		if err := jsonUnmarshal(data, &s); err != nil {
			return err
		}
		*a = Audience{s}
		return nil
	}
	var arr []string
	if err := jsonUnmarshal(data, &arr); err != nil {
		return err
	}
	*a = Audience(arr)
	return nil
}

// Contains reports whether the audience list contains target.
func (a Audience) Contains(target string) bool {
	for _, v := range a {
		if v == target {
			return true
		}
	}
	return false
}

// UserInfo represents the /oidc/userinfo response.
type UserInfo struct {
	Sub           string   `json:"sub"`
	TenantID      string   `json:"tid,omitempty"`
	Email         string   `json:"email,omitempty"`
	EmailVerified bool     `json:"email_verified,omitempty"`
	Name          string   `json:"name,omitempty"`
	GivenName     string   `json:"given_name,omitempty"`
	FamilyName    string   `json:"family_name,omitempty"`
	Picture       string   `json:"picture,omitempty"`
	Roles         []string `json:"roles,omitempty"`
}

// IntrospectionResponse represents the /oauth/introspect response (RFC 7662).
type IntrospectionResponse struct {
	Active    bool     `json:"active"`
	Scope     string   `json:"scope,omitempty"`
	ClientID  string   `json:"client_id,omitempty"`
	Subject   string   `json:"sub,omitempty"`
	TenantID  string   `json:"tid,omitempty"`
	Roles     []string `json:"roles,omitempty"`
	ExpiresAt int64    `json:"exp,omitempty"`
	IssuedAt  int64    `json:"iat,omitempty"`
	TokenType string   `json:"token_type,omitempty"`
}

// PKCEPair holds a PKCE S256 verifier and challenge.
type PKCEPair struct {
	CodeVerifier  string
	CodeChallenge string
	Method        string
}

// AuthorizeOptions customizes an authorization URL.
type AuthorizeOptions struct {
	RedirectURI   string
	Scopes        []string
	State         string
	Nonce         string
	CodeChallenge string
	Prompt        string
	LoginHint     string
}

// OAuthError represents an OAuth2/OIDC error returned by the provider.
type OAuthError struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
	StatusCode  int    `json:"-"`
}

func (e *OAuthError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("trustport oauth error (%s): %s", e.Code, e.Description)
	}
	return fmt.Sprintf("trustport oauth error: %s", e.Code)
}
