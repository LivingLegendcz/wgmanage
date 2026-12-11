package notify

import (
	"bytes"
	"context"
	"fmt"
	"net"

	"github.com/wneessen/go-mail"
)

type EmailNotifier struct {
	host     string
	port     int
	user     string
	password string
	from     string
	// STARTTLS = false explicitly allows an unencrypted connection to a
	// remote relay (opportunistic STARTTLS). nil/true = TLS is mandatory.
	STARTTLS *bool
}

func NewEmailNotifier(host string, port int, user, password, from string) *EmailNotifier {
	return &EmailNotifier{host: host, port: port, user: user, password: password, from: from}
}

// allowsPlaintext reports whether the connection may fall back to plain SMTP:
// only for a relay on localhost, or when smtp.starttls = false is set
// explicitly (e.g. an internal relay on port 25 without TLS).
func (e *EmailNotifier) allowsPlaintext() bool {
	if e.port == 465 {
		return false
	}
	return isLoopback(e.host) || (e.STARTTLS != nil && !*e.STARTTLS)
}

// tlsOptions enforces encryption: implicit TLS on port 465, mandatory
// STARTTLS elsewhere unless allowsPlaintext.
func (e *EmailNotifier) tlsOptions() []mail.Option {
	var opts []mail.Option
	switch {
	case e.port == 465:
		opts = append(opts, mail.WithSSLPort(false))
	case e.allowsPlaintext():
		opts = append(opts, mail.WithTLSPortPolicy(mail.TLSOpportunistic))
	default:
		opts = append(opts, mail.WithTLSPortPolicy(mail.TLSMandatory))
	}
	// WithTLSPortPolicy/WithSSLPort set a default port; the configured one wins.
	if e.port != 0 {
		opts = append(opts, mail.WithPort(e.port))
	}
	return opts
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (e *EmailNotifier) Send(ctx context.Context, msg Message) error {
	m := mail.NewMsg()
	if err := m.From(e.from); err != nil {
		return fmt.Errorf("email from: %w", err)
	}
	if err := m.To(msg.Recipient); err != nil {
		return fmt.Errorf("email to: %w", err)
	}
	m.Subject("WireGuard VPN – konfigurace pro " + msg.PeerName)

	body := fmt.Sprintf("Dobrý den,\n\nje pro vás připravena WireGuard konfigurace pro zařízení: %s\n", msg.PeerName)
	if msg.ClaimURL != "" {
		body += fmt.Sprintf("\nKonfiguraci si stáhněte nebo naskenujte QR kód na jednorázovém odkazu:\n%s\n", msg.ClaimURL)
		if exp := expiryText(msg.ExpiresAt); exp != "" {
			body += fmt.Sprintf("(platnost do %s, odkaz lze otevřít jen jednou)\n", exp)
		}
	}
	if len(msg.Config) > 0 {
		body += "\nKonfigurace je také v příloze. Po importu e-mail smažte, obsahuje privátní klíč.\n"
	}
	body += "\nKonfiguraci importujte do aplikace WireGuard.\n"
	m.SetBodyString(mail.TypeTextPlain, body)

	if len(msg.Config) > 0 {
		name := msg.FileName
		if name == "" {
			name = "wg-" + msg.PeerName + ".conf"
		}
		if err := m.AttachReader(name, bytes.NewReader([]byte(msg.Config))); err != nil {
			return fmt.Errorf("attach config: %w", err)
		}
	}
	if len(msg.QRCodePNG) > 0 {
		if err := m.AttachReader("qr-"+msg.PeerName+".png", bytes.NewReader(msg.QRCodePNG)); err != nil {
			return fmt.Errorf("attach qr: %w", err)
		}
	}

	opts := append(e.tlsOptions(),
		mail.WithUsername(e.user),
		mail.WithPassword(e.password),
	)
	if e.user != "" {
		opts = append(opts, mail.WithSMTPAuth(mail.SMTPAuthPlain))
	}
	c, err := mail.NewClient(e.host, opts...)
	if err != nil {
		return fmt.Errorf("smtp client: %w", err)
	}
	return c.DialAndSendWithContext(ctx, m)
}
