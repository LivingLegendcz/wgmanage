package notify

import (
	"context"
	"time"
)

// Message carries everything needed to deliver a WireGuard config to a user.
type Message struct {
	PeerName  string
	Config    string    // raw .conf content (only attached when explicitly enabled)
	QRCodePNG []byte    // rendered QR PNG (only attached when explicitly enabled)
	ClaimURL  string    // one-time claim URL
	ExpiresAt time.Time // claim URL expiry
	Recipient string    // email address, Threema ID, etc.
	FileName  string    // attachment name, e.g. wg0-alice.conf
}

// Notifier is the interface all delivery backends implement.
type Notifier interface {
	Send(ctx context.Context, msg Message) error
}

func expiryText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format("2. 1. 2006 15:04")
}
