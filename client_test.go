package identity_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	identity "github.com/trustportidentity/identity-go"
	"github.com/trustportidentity/identity-go/adapter/identityhttp"
)

func signTestJWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	bodyJSON, _ := json.Marshal(claims)
	h := base64.RawURLEncoding.EncodeToString(hdrJSON)
	b := base64.RawURLEncoding.EncodeToString(bodyJSON)
	sum := sha256.Sum256([]byte(h + "." + b))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return h + "." + b + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCFlowAndJWTVerification(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	const kid = "test-key-1"

	var srvURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 srvURL,
			"authorization_endpoint": srvURL + "/oauth/authorize",
			"token_endpoint":         srvURL + "/oauth/token",
			"userinfo_endpoint":      srvURL + "/oidc/userinfo",
			"jwks_uri":               srvURL + "/.well-known/jwks.json",
			"revocation_endpoint":    srvURL + "/oauth/revoke",
			"end_session_endpoint":   srvURL + "/oidc/logout",
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"kid": kid,
				"use": "sig",
				"alg": "RS256",
				"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
			}},
		})
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		now := time.Now().Unix()
		idTok := signTestJWT(t, priv, kid, map[string]any{
			"sub":   "user-123",
			"iss":   srvURL,
			"aud":   "client-abc",
			"tid":   "tenant-xyz",
			"email": "ada@civehub.com",
			"name":  "Ada Obi",
			"roles": []string{"admin"},
			"nonce": "nonce-1",
			"iat":   now,
			"exp":   now + 900,
		})
		accTok := signTestJWT(t, priv, kid, map[string]any{
			"sub":   "user-123",
			"iss":   srvURL,
			"tid":   "tenant-xyz",
			"roles": []string{"admin"},
			"iat":   now,
			"exp":   now + 900,
		})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  accTok,
			"id_token":      idTok,
			"refresh_token": "ref-1",
			"token_type":    "Bearer",
			"expires_in":    900,
		})
	})
	mux.HandleFunc("/oidc/userinfo", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":   "user-123",
			"email": "ada@civehub.com",
			"name":  "Ada Obi",
			"tid":   "tenant-xyz",
		})
	})
	mux.HandleFunc("/oauth/revoke", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	srvURL = srv.URL

	client, err := identity.NewClient(identity.Config{
		Issuer:       srvURL,
		ClientID:     "client-abc",
		ClientSecret: "test_mock_secret",
		RedirectURI:  "https://my.civehub.com/sso/trustport/callback",
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	pkce, err := identity.GeneratePKCE()
	if err != nil {
		t.Fatalf("generate pkce: %v", err)
	}
	authURL, err := client.BuildAuthorizationURL(identity.AuthorizeOptions{
		State:         "st-1",
		Nonce:         "nonce-1",
		CodeChallenge: pkce.CodeChallenge,
	})
	if err != nil {
		t.Fatalf("build auth url: %v", err)
	}
	parsedAuth, _ := url.Parse(authURL)
	if parsedAuth.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("expected S256 challenge method, got %s", parsedAuth.Query().Get("code_challenge_method"))
	}

	code, err := client.VerifyCallback(url.Values{
		"code":  {"auth-code-1"},
		"state": {"st-1"},
		"iss":   {srvURL},
	}, "st-1")
	if err != nil || code != "auth-code-1" {
		t.Fatalf("verify callback failed: code=%q err=%v", code, err)
	}

	tok, err := client.ExchangeCode(context.Background(), code, pkce.CodeVerifier, "")
	if err != nil {
		t.Fatalf("exchange code: %v", err)
	}

	claims, err := client.VerifyIDToken(context.Background(), tok.IDToken, "nonce-1")
	if err != nil {
		t.Fatalf("verify id token: %v", err)
	}
	if claims.Email != "ada@civehub.com" || claims.TenantID != "tenant-xyz" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	info, err := client.UserInfo(context.Background(), tok.AccessToken)
	if err != nil || info.Email != "ada@civehub.com" {
		t.Fatalf("userinfo failed: %+v err=%v", info, err)
	}

	// Test HTTP middleware
	handler := identityhttp.RequireAuth(client)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cl, ok := identityhttp.ClaimsFromContext(r.Context())
		if !ok || cl.Subject != "user-123" {
			t.Fatalf("missing claims in middleware context")
		}
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from middleware, got %d", rec.Code)
	}
}
