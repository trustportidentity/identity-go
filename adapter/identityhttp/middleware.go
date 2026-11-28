package identityhttp

import (
	"context"
	"net/http"
	"strings"

	identity "github.com/trustportidentity/identity-go"
)

type contextKey struct{}

// ClaimsFromContext extracts validated TrustPort Claims from the request context.
func ClaimsFromContext(ctx context.Context) (*identity.Claims, bool) {
	claims, ok := ctx.Value(contextKey{}).(*identity.Claims)
	return claims, ok && claims != nil
}

// RequireAuth verifies the Bearer JWT against TrustPort JWKS and injects Claims into context.
func RequireAuth(client *identity.Client) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hdr := r.Header.Get("Authorization")
			if len(hdr) < 8 || !strings.EqualFold(hdr[:7], "Bearer ") {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_request"`)
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
			claims, err := client.VerifyAccessToken(r.Context(), strings.TrimSpace(hdr[7:]))
			if err != nil {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
				http.Error(w, `{"error":"invalid_token"}`, http.StatusUnauthorized)
				return
			}
			ctx := context.WithValue(r.Context(), contextKey{}, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
