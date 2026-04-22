package notify

import (
	"context"
	"fmt"
)

// Message carries everything needed to deliver a WireGuard config to a user.
type Message struct {
	PeerName  string
	Config    string // raw .conf content
	QRCodePNG []byte // rendered QR PNG
	ClaimURL  string // one-time download URL (optional)
	Recipient string // email address, Threema ID, etc.
}

// Notifier is the interface all delivery backends implement.
type Notifier interface {
	Send(ctx context.Context, msg Message) error
	Name() string
}

// Dispatcher routes messages to the appropriate backend.
type Dispatcher struct {
	backends map[string]Notifier
}

func NewDispatcher() *Dispatcher {
	return &Dispatcher{backends: make(map[string]Notifier)}
}

func (d *Dispatcher) Register(n Notifier) {
	d.backends[n.Name()] = n
}

func (d *Dispatcher) Send(ctx context.Context, channel string, msg Message) error {
	n, ok := d.backends[channel]
	if !ok {
		return fmt.Errorf("unknown delivery channel: %s", channel)
	}
	return n.Send(ctx, msg)
}
