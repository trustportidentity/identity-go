# TrustPort Identity Go SDK

Official Go SDK for integrating **TrustPort Identity** into Go web applications, APIs, and provisioning workflows using OAuth 2.0, OpenID Connect (OIDC), PKCE, JWKS token verification, and directory sync.

## Requirements

- Go `1.22` or later
- A TrustPort Identity application (`client_id`, `redirect_uri`, and `client_secret` for confidential server-side apps)

## Installation

```bash
go get github.com/trustportidentity/identity-go@v1.0.0
```

## Quick Start

### 1. Initialize the Client

```go
package main

import (
	"log"
	"time"

	identity "github.com/trustportidentity/identity-go"
)

func newTrustPortClient() *identity.Client {
	client, err := identity.NewClient(identity.Config{
		Issuer:       "https://id.trustportidentity.com",
		ClientID:     "YOUR_CLIENT_ID",
		ClientSecret: "YOUR_CLIENT_SECRET", // Omit for public PKCE clients
		RedirectURI:  "https://app.example.com/auth/callback",
		Scopes:       []string{"openid", "profile", "email"},
		JWKSCacheTTL: time.Hour,
	})
	if err != nil {
		log.Fatal(err)
	}
	return client
}
```

### 2. Start Sign-In (Authorization Code + PKCE)

Generate `state`, `nonce`, and a `PKCEPair` per login attempt, store `state`, `nonce`, and `pkce.CodeVerifier` in an `HttpOnly` session or cookie, and redirect the user to the authorization URL:

```go
pkce, err := identity.GeneratePKCE()
if err != nil {
	return err
}
state, err := identity.GenerateState()
if err != nil {
	return err
}
nonce, err := identity.GenerateNonce()
if err != nil {
	return err
}

authURL, err := client.BuildAuthorizationURL(identity.AuthorizeOptions{
	State:         state,
	Nonce:         nonce,
	CodeChallenge: pkce.CodeChallenge,
})
if err != nil {
	return err
}
// Store state, nonce, and pkce.CodeVerifier in the user's session, then redirect to authURL.
```

### 3. Handle the Callback & Verify the ID Token

```go
// Verify state and issuer mix-up protection, then extract the authorization code
code, err := client.VerifyCallback(r.URL.Query(), expectedState)
if err != nil {
	http.Error(w, "Authentication failed", http.StatusBadRequest)
	return
}

// Exchange the authorization code for tokens
tokens, err := client.ExchangeCode(r.Context(), code, codeVerifier, "")
if err != nil {
	http.Error(w, "Token exchange failed", http.StatusBadGateway)
	return
}

// Verify the ID token signature (via JWKS) and nonce
claims, err := client.VerifyIDToken(r.Context(), tokens.IDToken, expectedNonce)
if err != nil {
	http.Error(w, "Invalid ID token", http.StatusUnauthorized)
	return
}

// claims.Subject, claims.Email, claims.Name, claims.Roles, claims.TenantID
```

### 4. Protect HTTP APIs with `identityhttp.RequireAuth`

Use the built-in `net/http` middleware to validate `Authorization: Bearer <token>` headers and attach verified claims to the request context:

```go
package main

import (
	"net/http"

	identity "github.com/trustportidentity/identity-go"
	"github.com/trustportidentity/identity-go/adapter/identityhttp"
)

func registerRoutes(mux *http.ServeMux, client *identity.Client) {
	protected := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := identityhttp.ClaimsFromContext(r.Context())
		if !ok {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		w.Write([]byte("Hello, " + claims.Email))
	})

	mux.Handle("/api/me", identityhttp.RequireAuth(client)(protected))
}
```

### 5. Refresh, UserInfo, Revoke, and Logout

```go
// Refresh an access token
refreshed, err := client.RefreshToken(ctx, tokens.RefreshToken)

// Fetch fresh user profile claims
profile, err := client.UserInfo(ctx, tokens.AccessToken)

// Revoke a token on sign-out
err = client.RevokeToken(ctx, tokens.RefreshToken, "refresh_token")

// Build end-session logout URL
logoutURL, err := client.BuildLogoutURL("https://app.example.com", state)
```

## Directory Sync & SCIM (`directory` package)

The `directory` subpackage helps synchronize users from CSV exports or external directory payloads using a **preview → review → apply** workflow with built-in guardrails and undo support:

```go
import "github.com/trustportidentity/identity-go/directory"

dirClient, err := directory.NewClient(directory.ClientConfig{
	BaseURL: "https://id.trustportidentity.com",
	APIKey:  "YOUR_DIRECTORY_API_KEY",
})
```

Available helpers:
- `directory.ParseSafeCSV(reader, opts)` — parses CSV user imports while neutralizing spreadsheet formula injection.
- `directory.FromCiveHubDirectory(users, opts)` / `directory.FromGoogleWorkspaceUsers(users, opts)` — normalizes exported directory records into `directory.Record` slices.
- `dirClient.PreviewImport(ctx, records, rules)` / `dirClient.ApplyImport(ctx, records, rules, planHash)` / `dirClient.PreviewAndApplySafe(ctx, records, rules, guard)` — dry-run and apply imports safely.
- `dirClient.UndoImport(ctx, runID)` — rolls back an import run.
- `dirClient.CreateSCIMUser(ctx, user)` / `dirClient.DeactivateSCIMUser(ctx, scimUserID)` — SCIM 2.0 user lifecycle operations.

## Configuration Reference

| Field | Required | Description |
| :--- | :--- | :--- |
| `Issuer` | Yes | Base URL of your TrustPort Identity tenant (no trailing path). |
| `ClientID` | Yes* | OAuth 2.0 client identifier (*required for auth URLs and token exchange). |
| `ClientSecret` | No | Client secret for confidential server-side applications. Omit for public PKCE clients. |
| `RedirectURI` | No | Default callback URL registered in TrustPort Identity. |
| `Scopes` | No | Defaults to `["openid", "profile", "email"]`. |
| `HTTPClient` | No | Custom `*http.Client` (defaults to a 15s timeout). |
| `JWKSCacheTTL` | No | JWKS key cache duration (defaults to `1h`). |

## Security Best Practices

- Keep `ClientSecret` and `APIKey` in environment variables or a secret manager — never commit them to source control or expose them to browser clients.
- Always generate a fresh `state`, `nonce`, and PKCE pair per login request and bind them to the user's session via `HttpOnly`, `Secure`, `SameSite=Lax` cookies.
- Always call `VerifyCallback` and `VerifyIDToken` rather than decoding JWT payloads without signature verification.
