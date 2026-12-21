package notify

import (
	"context"
	"errors"
	"fmt"
	"strings"

	mail "github.com/wneessen/go-mail"

	"github.com/smartcard-go/piv-pki/internal/tlsconfig"
)

// EmailConfig configures the SMTP email notifier (powered by wneessen/go-mail).
type EmailConfig struct {
	Host     string
	Port     int // default 587
	Username string
	Password string
	From     string
	To       []string
	NoTLS    bool // allow plaintext SMTP for local dev/mailhog only
}

// EmailNotifier delivers PKI alerts over SMTP using github.com/wneessen/go-mail.
type EmailNotifier struct {
	cfg EmailConfig
}

// NewEmail constructs an EmailNotifier.
func NewEmail(cfg EmailConfig) (*EmailNotifier, error) {
	cfg.Host = strings.TrimSpace(cfg.Host)
	cfg.From = strings.TrimSpace(cfg.From)
	if cfg.Host == "" {
		return nil, errors.New("smtp host is required")
	}
	if cfg.From == "" {
		return nil, errors.New("smtp from address is required")
	}
	if cfg.Port <= 0 {
		cfg.Port = 587
	}
	var to []string
	for _, addr := range cfg.To {
		if s := strings.TrimSpace(addr); s != "" {
			to = append(to, s)
		}
	}
	cfg.To = to
	return &EmailNotifier{cfg: cfg}, nil
}

// Name returns "email".
func (*EmailNotifier) Name() string { return "email" }

// Send delivers ev to all configured admin recipients.
func (e *EmailNotifier) Send(ctx context.Context, ev *Event) error {
	if len(e.cfg.To) == 0 {
		return nil
	}
	var body strings.Builder
	if ev.Summary != "" {
		body.WriteString(ev.Summary + "\n\n")
	}
	for _, it := range ev.Expiring {
		fmt.Fprintf(&body, "- [%s] %s (%s) — expires %s\n", it.Kind, it.ID, it.Subject, it.ExpiresAt)
	}
	if !ev.SentAt.IsZero() {
		fmt.Fprintf(&body, "\nSource: %s | %s\n", ev.Source, ev.SentAt.UTC().Format("2006-01-02T15:04:05Z"))
	}
	return e.SendDirect(ctx, e.cfg.To, ev.Title, body.String())
}

// SendDirect sends a plain-text email to explicit recipients (used for
// individual cardholder expiry renewal notices).
func (e *EmailNotifier) SendDirect(ctx context.Context, to []string, subject, body string) error {
	if len(to) == 0 {
		return nil
	}
	msg := mail.NewMsg()
	if err := msg.From(e.cfg.From); err != nil {
		return fmt.Errorf("smtp from: %w", err)
	}
	if err := msg.To(to...); err != nil {
		return fmt.Errorf("smtp to: %w", err)
	}
	msg.Subject(subject)
	msg.SetBodyString(mail.TypeTextPlain, body)

	opts := []mail.Option{
		mail.WithPort(e.cfg.Port),
	}
	if e.cfg.NoTLS {
		opts = append(opts, mail.WithTLSPolicy(mail.NoTLS))
	} else {
		opts = append(opts,
			mail.WithTLSPolicy(mail.TLSMandatory),
			mail.WithTLSConfig(tlsconfig.Client(false)),
		)
	}
	if e.cfg.Username != "" {
		opts = append(opts,
			mail.WithSMTPAuth(mail.SMTPAuthPlain),
			mail.WithUsername(e.cfg.Username),
			mail.WithPassword(e.cfg.Password),
		)
	}
	client, err := mail.NewClient(e.cfg.Host, opts...)
	if err != nil {
		return fmt.Errorf("smtp client: %w", err)
	}
	if err := client.DialAndSendWithContext(ctx, msg); err != nil {
		return fmt.Errorf("smtp send: %w", err)
	}
	return nil
}
