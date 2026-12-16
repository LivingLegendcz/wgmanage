package notify

import (
	"context"
	"time"

	"github.com/LivingLegendcz/wgmanage/internal/i18n"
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
	Lang      i18n.Lang // message language; empty = server default (server.language)
}

// Notifier is the interface all delivery backends implement.
type Notifier interface {
	Send(ctx context.Context, msg Message) error
}

func expiryText(l i18n.Lang, t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return i18n.FormatTime(l, t)
}
