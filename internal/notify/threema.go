package notify

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ThreemaNotifier sends messages via Threema Gateway (https://gateway.threema.ch).
// Uses the simple (non-E2E) API — messages are TLS-encrypted in transit.
// Gateway ID starts with *, recipient ID is 8-char Threema identity.
type ThreemaNotifier struct {
	gatewayID string // e.g. "*MYGATE1"
	apiSecret string
	client    *http.Client
}

func NewThreemaNotifier(gatewayID, apiSecret string) *ThreemaNotifier {
	return &ThreemaNotifier{
		gatewayID: gatewayID,
		apiSecret: apiSecret,
		client:    &http.Client{Timeout: 15 * time.Second},
	}
}

func (t *ThreemaNotifier) Name() string { return "threema" }

// Send sends a text message to the recipient's Threema ID.
// Recipient field must be an 8-char Threema ID (e.g. "ECHOECHO").
// The message contains the claim URL and a note about QR code.
func (t *ThreemaNotifier) Send(_ context.Context, msg Message) error {
	text := fmt.Sprintf("🔐 WireGuard VPN – %s\n\nVaše konfigurace je připravena.", msg.PeerName)
	if msg.ClaimURL != "" {
		text += fmt.Sprintf("\n\n📎 Stáhněte si konfiguraci nebo naskenujte QR kód:\n%s\n\n(Odkaz je jednorázový, platí 24 hodin)", msg.ClaimURL)
	}

	data := url.Values{
		"from":   {t.gatewayID},
		"to":     {msg.Recipient},
		"secret": {t.apiSecret},
		"text":   {text},
	}

	resp, err := t.client.Post(
		"https://msgapi.threema.ch/send_simple",
		"application/x-www-form-urlencoded",
		strings.NewReader(data.Encode()),
	)
	if err != nil {
		return fmt.Errorf("threema request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("threema API error %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}
