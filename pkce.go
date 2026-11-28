package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// GeneratePKCE creates a cryptographically random PKCE S256 verifier and challenge.
func GeneratePKCE() (*PKCEPair, error) {
	verifier, err := randomBase64URL(48)
	if err != nil {
		return nil, fmt.Errorf("generate pkce verifier: %w", err)
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	return &PKCEPair{
		CodeVerifier:  verifier,
		CodeChallenge: challenge,
		Method:        "S256",
	}, nil
}

// GenerateState creates a cryptographically random OAuth2 state parameter.
func GenerateState() (string, error) {
	return randomBase64URL(32)
}

// GenerateNonce creates a cryptographically random OIDC nonce parameter.
func GenerateNonce() (string, error) {
	return randomBase64URL(32)
}

func randomBase64URL(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
