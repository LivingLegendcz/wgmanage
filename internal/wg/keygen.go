package wg

import (
	"fmt"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type KeyPair struct {
	PrivateKey   string
	PublicKey    string
	PresharedKey string
}

func GenerateKeyPair() (KeyPair, error) {
	priv, err := wgtypes.GenerateKey()
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate private key: %w", err)
	}
	psk, err := wgtypes.GenerateKey()
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate preshared key: %w", err)
	}
	return KeyPair{
		PrivateKey:   priv.String(),
		PublicKey:    priv.PublicKey().String(),
		PresharedKey: psk.String(),
	}, nil
}

// ParsePublicKey validates a base64 WireGuard public key supplied by a client
// and returns it in canonical form.
func ParsePublicKey(s string) (string, error) {
	k, err := wgtypes.ParseKey(s)
	if err != nil {
		return "", fmt.Errorf("invalid public key: %w", err)
	}
	if k == (wgtypes.Key{}) {
		return "", fmt.Errorf("invalid public key: all zero")
	}
	return k.String(), nil
}

// GeneratePresharedKey returns a fresh random preshared key.
func GeneratePresharedKey() (string, error) {
	k, err := wgtypes.GenerateKey()
	if err != nil {
		return "", fmt.Errorf("generate preshared key: %w", err)
	}
	return k.String(), nil
}
