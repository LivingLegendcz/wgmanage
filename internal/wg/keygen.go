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
