package notify

import (
	"bytes"
	"context"
	"fmt"
	"net"

	"github.com/LivingLegendcz/wgmanage/internal/i18n"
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
	l := i18n.Or(msg.Lang)
	m.Subject(i18n.T(l, "msg.email.subject", msg.PeerName))

	body := i18n.T(l, "msg.email.intro", msg.PeerName)
	if msg.ClaimURL != "" {
		body += i18n.T(l, "msg.email.link", msg.ClaimURL)
		if exp := expiryText(l, msg.ExpiresAt); exp != "" {
			body += i18n.T(l, "msg.email.valid", exp)
		}
	}
	if len(msg.Config) > 0 {
		body += i18n.T(l, "msg.email.attached")
	}
	body += i18n.T(l, "msg.email.import")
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
