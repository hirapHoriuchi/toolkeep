// Package notify sends e-mail: one-time codes and security notices.
package notify

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

// sendTimeout bounds one delivery attempt, including connecting.
const sendTimeout = 30 * time.Second

// Mailer sends plain-text e-mail.
type Mailer interface {
	Send(ctx context.Context, to, subject, body string) error
}

// ErrNotConfigured is returned when no SMTP server is set up.
var ErrNotConfigured = errors.New("e-mail is not configured (set DRAWBRIDGE_SMTP_URL)")

// Disabled is the Mailer used when SMTP is not configured.
type Disabled struct{}

// Send always fails with ErrNotConfigured.
func (Disabled) Send(context.Context, string, string, string) error { return ErrNotConfigured }

// SMTP delivers through an SMTP server.
//
// smtps://host:465 uses implicit TLS. smtp://host:587 requires STARTTLS; add
// ?insecure=true only for a local test server such as the development mail catcher.
type SMTP struct {
	addr     string
	host     string
	implicit bool
	insecure bool
	auth     smtp.Auth
	from     string
}

// NewSMTP builds an SMTP mailer from a URL like smtp://user:pass@host:587.
func NewSMTP(u *url.URL, from string) (*SMTP, error) {
	if _, err := mail(from); err != nil {
		return nil, fmt.Errorf("smtp from: %w", err)
	}
	m := &SMTP{
		host:     u.Hostname(),
		implicit: u.Scheme == "smtps",
		insecure: u.Query().Get("insecure") == "true",
		from:     from,
	}
	port := u.Port()
	if port == "" {
		port = "587"
		if m.implicit {
			port = "465"
		}
	}
	m.addr = net.JoinHostPort(m.host, port)
	if u.User != nil {
		pass, _ := u.User.Password()
		m.auth = smtp.PlainAuth("", u.User.Username(), pass, m.host)
	}
	return m, nil
}

// Send delivers one message.
func (m *SMTP) Send(ctx context.Context, to, subject, body string) error {
	if _, err := mail(to); err != nil {
		return fmt.Errorf("recipient: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()

	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", m.addr)
	if err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	deadline, _ := ctx.Deadline()
	_ = raw.SetDeadline(deadline)
	conn := raw
	tlsConfig := &tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12}
	if m.implicit {
		conn = tls.Client(raw, tlsConfig)
	}
	c, err := smtp.NewClient(conn, m.host)
	if err != nil {
		raw.Close()
		return fmt.Errorf("smtp: %w", err)
	}
	defer c.Close()

	if !m.implicit {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(tlsConfig); err != nil {
				return fmt.Errorf("smtp starttls: %w", err)
			}
		} else if !m.insecure {
			return errors.New("smtp: server does not offer STARTTLS; refusing to send in plain text")
		}
	}
	if m.auth != nil {
		if err := c.Auth(m.auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := c.Mail(m.from); err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	if err := c.Rcpt(to); err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	if _, err := w.Write(compose(m.from, to, subject, body, time.Now())); err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp: %w", err)
	}
	return c.Quit()
}

// mail rejects addresses that could inject SMTP commands or headers.
func mail(addr string) (string, error) {
	if addr == "" || strings.ContainsAny(addr, "\r\n<>") || !strings.Contains(addr, "@") {
		return "", fmt.Errorf("invalid address %q", addr)
	}
	return addr, nil
}

func compose(from, to, subject, body string, now time.Time) []byte {
	id := make([]byte, 12)
	rand.Read(id)
	domain := from[strings.LastIndex(from, "@")+1:]
	var b strings.Builder
	header := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	header("From", from)
	header("To", to)
	header("Subject", mime.QEncoding.Encode("utf-8", subject))
	header("Date", now.Format(time.RFC1123Z))
	header("Message-ID", "<"+hex.EncodeToString(id)+"@"+domain+">")
	header("MIME-Version", "1.0")
	header("Content-Type", "text/plain; charset=utf-8")
	header("Content-Transfer-Encoding", "8bit")
	b.WriteString("\r\n")
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n"))
	return []byte(b.String())
}
