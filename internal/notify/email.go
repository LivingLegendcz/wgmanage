package notify

import (
	"bytes"
	"context"
	"fmt"

	"github.com/wneessen/go-mail"
)

type EmailNotifier struct {
	host     string
	port     int
	user     string
	password string
	from     string
	startTLS bool
}

func NewEmailNotifier(host string, port int, user, password, from string, startTLS bool) *EmailNotifier {
	return &EmailNotifier{host: host, port: port, user: user, password: password, from: from, startTLS: startTLS}
}

func (e *EmailNotifier) Name() string { return "email" }

func (e *EmailNotifier) Send(ctx context.Context, msg Message) error {
	m := mail.NewMsg()
	if err := m.From(e.from); err != nil {
		return fmt.Errorf("email from: %w", err)
	}
	if err := m.To(msg.Recipient); err != nil {
		return fmt.Errorf("email to: %w", err)
	}
	m.Subject("WireGuard VPN – konfigurace pro " + msg.PeerName)

	body := fmt.Sprintf("Dobrý den,\n\npřílohou zasíláme WireGuard konfiguraci pro zařízení: %s\n", msg.PeerName)
	if msg.ClaimURL != "" {
		body += fmt.Sprintf("\nNebo si stáhněte/naskenujte QR kód na:\n%s\n(platnost 24 hodin)\n", msg.ClaimURL)
	}
	body += "\nKonfiguraci importujte do aplikace WireGuard.\n"
	m.SetBodyString(mail.TypeTextPlain, body)

	if len(msg.Config) > 0 {
		if err := m.AttachReader("wg0-"+msg.PeerName+".conf", bytes.NewReader([]byte(msg.Config))); err != nil {
			return fmt.Errorf("attach config: %w", err)
		}
	}
	if len(msg.QRCodePNG) > 0 {
		if err := m.AttachReader("qr-"+msg.PeerName+".png", bytes.NewReader(msg.QRCodePNG)); err != nil {
			return fmt.Errorf("attach qr: %w", err)
		}
	}

	var tlsPolicy mail.TLSPolicy
	if e.startTLS {
		tlsPolicy = mail.TLSMandatory
	} else {
		tlsPolicy = mail.TLSOpportunistic
	}
	c, err := mail.NewClient(e.host,
		mail.WithPort(e.port),
		mail.WithUsername(e.user),
		mail.WithPassword(e.password),
		mail.WithTLSPolicy(tlsPolicy),
	)
	if err != nil {
		return fmt.Errorf("smtp client: %w", err)
	}
	return c.DialAndSendWithContext(ctx, m)
}
