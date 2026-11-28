package identity

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

func jsonUnmarshal(data []byte, v any) error {
	return json.Unmarshal(data, v)
}

// VerifyIDToken validates an OIDC ID token's RS256 signature, issuer, audience, expiry, and optional nonce.
func (c *Client) VerifyIDToken(ctx context.Context, rawToken, expectedNonce string) (*Claims, error) {
	claims, err := c.verifyJWT(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	if c.cfg.ClientID != "" && !claims.Audience.Contains(c.cfg.ClientID) {
		return nil, fmt.Errorf("token audience %v does not include client_id %q", claims.Audience, c.cfg.ClientID)
	}
	if expectedNonce != "" && claims.Nonce != expectedNonce {
		return nil, fmt.Errorf("token nonce mismatch")
	}
	return claims, nil
}

// VerifyAccessToken validates a TrustPort RS256 access token's signature, issuer, and expiry.
func (c *Client) VerifyAccessToken(ctx context.Context, rawToken string) (*Claims, error) {
	return c.verifyJWT(ctx, rawToken)
}

func (c *Client) verifyJWT(ctx context.Context, rawToken string) (*Claims, error) {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed JWT: expected 3 segments")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode JWT header: %w", err)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, fmt.Errorf("parse JWT header: %w", err)
	}
	if hdr.Alg != "RS256" {
		return nil, fmt.Errorf("unsupported JWT algorithm %q: expected RS256", hdr.Alg)
	}

	disc, err := c.Discover(ctx)
	if err != nil {
		return nil, err
	}

	pubKey, err := c.jwks.getKey(ctx, c.httpClient, disc.JWKSUri, hdr.Kid)
	if err != nil {
		return nil, fmt.Errorf("resolve signing key: %w", err)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decode JWT signature: %w", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return nil, fmt.Errorf("invalid JWT signature: %w", err)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode JWT payload: %w", err)
	}

	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("parse JWT claims: %w", err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(payloadBytes, &rawMap); err == nil {
		claims.Raw = rawMap
	}

	now := time.Now().Unix()
	const clockSkew = 30
	if claims.ExpiresAt > 0 && now-clockSkew > claims.ExpiresAt {
		return nil, fmt.Errorf("token expired")
	}
	if claims.NotBefore > 0 && now+clockSkew < claims.NotBefore {
		return nil, fmt.Errorf("token not yet valid")
	}

	expectedIss := strings.TrimRight(disc.Issuer, "/")
	actualIss := strings.TrimRight(claims.Issuer, "/")
	if expectedIss != "" && actualIss != expectedIss {
		return nil, fmt.Errorf("issuer mismatch: got %q, want %q", claims.Issuer, disc.Issuer)
	}

	return &claims, nil
}
