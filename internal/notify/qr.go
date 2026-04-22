package notify

import (
	"fmt"
	"os"

	"github.com/skip2/go-qrcode"
)

// RenderQRPNG returns a PNG image of the WireGuard config QR code.
func RenderQRPNG(config string) ([]byte, error) {
	png, err := qrcode.Encode(config, qrcode.Medium, 256)
	if err != nil {
		return nil, fmt.Errorf("render QR PNG: %w", err)
	}
	return png, nil
}

// PrintQRTerminal prints a UTF-8 QR code to stdout for CLI use.
func PrintQRTerminal(config string) error {
	q, err := qrcode.New(config, qrcode.Medium)
	if err != nil {
		return fmt.Errorf("create QR: %w", err)
	}
	fmt.Fprint(os.Stdout, q.ToSmallString(false))
	return nil
}
