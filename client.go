package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Client is a reusable TrustPort Identity OAuth2/OIDC client.
type Client struct {
	cfg        Config
	httpClient *http.Client
	jwks       *jwksCache

	discMu sync.RWMutex
	disc   *DiscoveryDocument
}

// NewClient constructs a TrustPort Identity client.
func NewClient(cfg Config) (*Client, error) {
	cfg.Issuer = strings.TrimRight(strings.TrimSpace(cfg.Issuer), "/")
	if cfg.Issuer == "" {
		return nil, fmt.Errorf("trustport identity: Issuer is required")
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &Client{
		cfg:        cfg,
		httpClient: httpClient,
		jwks:       newJWKSCache(cfg.JWKSCacheTTL),
	}, nil
}

// Issuer returns the configured issuer URL without trailing slash.
func (c *Client) Issuer() string {
	return c.cfg.Issuer
}

// Discover fetches and caches /.well-known/openid-configuration.
func (c *Client) Discover(ctx context.Context) (*DiscoveryDocument, error) {
	c.discMu.RLock()
	if c.disc != nil {
		d := c.disc
		c.discMu.RUnlock()
		return d, nil
	}
	c.discMu.RUnlock()

	c.discMu.Lock()
	defer c.discMu.Unlock()
	if c.disc != nil {
		return c.disc, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.Issuer+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, fmt.Errorf("build discovery request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch openid configuration: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("openid configuration returned status %d", resp.StatusCode)
	}

	var doc DiscoveryDocument
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode openid configuration: %w", err)
	}
	if doc.AuthorizationEndpoint == "" {
		doc.AuthorizationEndpoint = c.cfg.Issuer + "/oauth/authorize"
	}
	if doc.TokenEndpoint == "" {
		doc.TokenEndpoint = c.cfg.Issuer + "/oauth/token"
	}
	if doc.UserInfoEndpoint == "" {
		doc.UserInfoEndpoint = c.cfg.Issuer + "/oidc/userinfo"
	}
	if doc.JWKSUri == "" {
		doc.JWKSUri = c.cfg.Issuer + "/.well-known/jwks.json"
	}
	if doc.EndSessionEndpoint == "" {
		doc.EndSessionEndpoint = c.cfg.Issuer + "/oidc/logout"
	}
	if doc.Issuer == "" {
		doc.Issuer = c.cfg.Issuer
	}

	c.disc = &doc
	return c.disc, nil
}

// BuildAuthorizationURL constructs the TrustPort /oauth/authorize URL.
func (c *Client) BuildAuthorizationURL(opts AuthorizeOptions) (string, error) {
	if c.cfg.ClientID == "" {
		return "", fmt.Errorf("trustport identity: ClientID is required")
	}
	redirectURI := opts.RedirectURI
	if redirectURI == "" {
		redirectURI = c.cfg.RedirectURI
	}
	if redirectURI == "" {
		return "", fmt.Errorf("trustport identity: RedirectURI is required")
	}
	scopes := opts.Scopes
	if len(scopes) == 0 {
		scopes = c.cfg.Scopes
	}

	authEndpoint := c.cfg.Issuer + "/oauth/authorize"
	c.discMu.RLock()
	if c.disc != nil && c.disc.AuthorizationEndpoint != "" {
		authEndpoint = c.disc.AuthorizationEndpoint
	}
	c.discMu.RUnlock()

	u, err := url.Parse(authEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", strings.Join(scopes, " "))
	if opts.State != "" {
		q.Set("state", opts.State)
	}
	if opts.Nonce != "" {
		q.Set("nonce", opts.Nonce)
	}
	if opts.CodeChallenge != "" {
		q.Set("code_challenge", opts.CodeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	if opts.Prompt != "" {
		q.Set("prompt", opts.Prompt)
	}
	if opts.LoginHint != "" {
		q.Set("login_hint", opts.LoginHint)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// VerifyCallback validates OAuth2 callback query parameters including RFC 9207 `iss` and `state`.
func (c *Client) VerifyCallback(query url.Values, expectedState string) (string, error) {
	if errCode := query.Get("error"); errCode != "" {
		return "", &OAuthError{
			Code:        errCode,
			Description: query.Get("error_description"),
		}
	}
	if expectedState != "" && query.Get("state") != expectedState {
		return "", fmt.Errorf("oauth state mismatch")
	}
	if iss := strings.TrimRight(query.Get("iss"), "/"); iss != "" && iss != c.cfg.Issuer {
		return "", fmt.Errorf("oauth issuer mix-up detected: got %q, want %q", iss, c.cfg.Issuer)
	}
	code := query.Get("code")
	if code == "" {
		return "", fmt.Errorf("missing authorization code in callback")
	}
	return code, nil
}

// ExchangeCode redeems an authorization code at /oauth/token.
func (c *Client) ExchangeCode(ctx context.Context, code, codeVerifier, redirectURI string) (*TokenResponse, error) {
	if redirectURI == "" {
		redirectURI = c.cfg.RedirectURI
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	if redirectURI != "" {
		form.Set("redirect_uri", redirectURI)
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	return c.postToken(ctx, form)
}

// RefreshToken rotates a refresh token at /oauth/token.
func (c *Client) RefreshToken(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	return c.postToken(ctx, form)
}

func (c *Client) postToken(ctx context.Context, form url.Values) (*TokenResponse, error) {
	disc, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}

	if c.cfg.ClientSecret == "" && c.cfg.ClientID != "" {
		form.Set("client_id", c.cfg.ClientID)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.cfg.ClientID != "" && c.cfg.ClientSecret != "" {
		creds := base64.StdEncoding.EncodeToString([]byte(c.cfg.ClientID + ":" + c.cfg.ClientSecret))
		req.Header.Set("Authorization", "Basic "+creds)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read token response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var oauthErr OAuthError
		if json.Unmarshal(body, &oauthErr) == nil && oauthErr.Code != "" {
			oauthErr.StatusCode = resp.StatusCode
			return nil, &oauthErr
		}
		return nil, fmt.Errorf("token endpoint returned status %d: %s", resp.StatusCode, string(body))
	}

	var tok TokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, fmt.Errorf("decode token response: %w", err)
	}
	return &tok, nil
}

// UserInfo fetches the authenticated user's profile from /oidc/userinfo.
func (c *Client) UserInfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	disc, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, disc.UserInfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("userinfo request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo returned status %d", resp.StatusCode)
	}
	var info UserInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return nil, fmt.Errorf("decode userinfo: %w", err)
	}
	return &info, nil
}

// RevokeToken revokes an access or refresh token via RFC 7009 (/oauth/revoke).
func (c *Client) RevokeToken(ctx context.Context, token, tokenTypeHint string) error {
	disc, err := c.Discover(ctx)
	if err != nil {
		return err
	}
	endpoint := disc.RevocationEndpoint
	if endpoint == "" {
		endpoint = c.cfg.Issuer + "/oauth/revoke"
	}
	form := url.Values{}
	form.Set("token", token)
	if tokenTypeHint != "" {
		form.Set("token_type_hint", tokenTypeHint)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("revoke request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("revoke returned status %d", resp.StatusCode)
	}
	return nil
}

// BuildLogoutURL constructs the RP-initiated OIDC logout URL.
func (c *Client) BuildLogoutURL(postLogoutRedirectURI, state string) (string, error) {
	endpoint := c.cfg.Issuer + "/oidc/logout"
	c.discMu.RLock()
	if c.disc != nil && c.disc.EndSessionEndpoint != "" {
		endpoint = c.disc.EndSessionEndpoint
	}
	c.discMu.RUnlock()

	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if postLogoutRedirectURI != "" {
		q.Set("post_logout_redirect_uri", postLogoutRedirectURI)
	}
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}
