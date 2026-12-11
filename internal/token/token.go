// Package token generates and verifies one-time claim tokens.
//
// A token is base64url(nonce[16] || HMAC-SHA256(masterSecret, nonce || peerID)).
// Only the SHA-256 hash of the token is persisted (see store.TokenStore), so a
// leaked tokens.yaml or backup does not contain usable links.
package token

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

const nonceLen = 16

// Generate creates a new token bound to peerID.
func Generate(peerID, masterSecret string) (string, error) {
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("rand: %w", err)
	}
	payload := append(nonce, sign(nonce, peerID, masterSecret)...)
	return base64.RawURLEncoding.EncodeToString(payload), nil
}

// Verify checks that tok was issued for peerID with masterSecret.
func Verify(tok, peerID, masterSecret string) bool {
	data, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(data) != nonceLen+sha256.Size {
		return false
	}
	nonce, sig := data[:nonceLen], data[nonceLen:]
	return subtle.ConstantTimeCompare(sig, sign(nonce, peerID, masterSecret)) == 1
}

// Hash returns the hex SHA-256 of a token — the only form stored on disk.
func Hash(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// NewID returns a random, non-secret identifier for listing/revoking tokens.
func NewID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func sign(nonce []byte, peerID, masterSecret string) []byte {
	mac := hmac.New(sha256.New, []byte(masterSecret))
	mac.Write(nonce)
	mac.Write([]byte(peerID))
	return mac.Sum(nil)
}
