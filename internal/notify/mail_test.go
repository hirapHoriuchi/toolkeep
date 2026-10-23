package notify

import (
	"bufio"
	"context"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

// fakeSMTP accepts one message without TLS and returns the DATA section.
func fakeSMTP(t *testing.T, starttls bool) (string, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	out := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		say := func(s string) { conn.Write([]byte(s + "\r\n")) }
		say("220 fake.test ESMTP")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					out <- data.String()
					say("250 queued")
					continue
				}
				data.WriteString(line)
				continue
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"):
				if starttls {
					say("250-fake.test")
					say("250 STARTTLS")
				} else {
					say("250 fake.test")
				}
			case strings.HasPrefix(cmd, "DATA"):
				inData = true
				say("354 go ahead")
			case strings.HasPrefix(cmd, "QUIT"):
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	return ln.Addr().String(), out
}

func TestSendPlainToLocalTestServer(t *testing.T) {
	addr, out := fakeSMTP(t, false)
	u, _ := url.Parse("smtp://" + addr + "?insecure=true")
	m, err := NewSMTP(u, "drawbridge@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(context.Background(), "root@example.com", "ログインコード", "Your code is 123456\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case msg := <-out:
		for _, want := range []string{"From: drawbridge@example.com", "To: root@example.com", "Subject: =?utf-8?q?", "Your code is 123456\r\n"} {
			if !strings.Contains(msg, want) {
				t.Errorf("message lacks %q:\n%s", want, msg)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no message received")
	}
}

func TestRefusesPlaintextWithoutOptIn(t *testing.T) {
	addr, _ := fakeSMTP(t, false)
	u, _ := url.Parse("smtp://" + addr)
	m, _ := NewSMTP(u, "drawbridge@example.com")
	err := m.Send(context.Background(), "root@example.com", "s", "b")
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("err = %v, want refusal without STARTTLS", err)
	}
}

func TestRejectsHeaderInjection(t *testing.T) {
	u, _ := url.Parse("smtp://127.0.0.1:1?insecure=true")
	m, _ := NewSMTP(u, "drawbridge@example.com")
	if err := m.Send(context.Background(), "a@example.com\r\nBcc: x@example.com", "s", "b"); err == nil {
		t.Error("accepted recipient with CRLF")
	}
	if _, err := NewSMTP(u, "bad\nfrom@example.com"); err == nil {
		t.Error("accepted sender with newline")
	}
}

func TestDisabled(t *testing.T) {
	if err := (Disabled{}).Send(context.Background(), "a@example.com", "s", "b"); err != ErrNotConfigured {
		t.Errorf("err = %v", err)
	}
}
