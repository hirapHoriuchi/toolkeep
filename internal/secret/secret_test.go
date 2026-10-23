package secret

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func testBox(t *testing.T) *Box {
	t.Helper()
	b, err := NewBox(bytes.Repeat([]byte{7}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealOpen(t *testing.T) {
	b := testBox(t)
	ct := b.Seal([]byte("dummy-secret"), []byte("row-1"))
	got, err := b.Open(ct, []byte("row-1"))
	if err != nil || string(got) != "dummy-secret" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if bytes.Contains(ct, []byte("dummy-secret")) {
		t.Error("ciphertext contains plaintext")
	}
	if ct2 := b.Seal([]byte("dummy-secret"), []byte("row-1")); bytes.Equal(ct, ct2) {
		t.Error("nonce reuse: identical ciphertexts")
	}
}

func TestOpenRejectsTampering(t *testing.T) {
	b := testBox(t)
	ct := b.Seal([]byte("dummy-secret"), []byte("row-1"))

	if _, err := b.Open(ct, []byte("row-2")); !errors.Is(err, ErrDecrypt) {
		t.Error("value moved to another row must not decrypt")
	}
	flipped := bytes.Clone(ct)
	flipped[len(flipped)-1] ^= 1
	if _, err := b.Open(flipped, []byte("row-1")); !errors.Is(err, ErrDecrypt) {
		t.Error("modified ciphertext must not decrypt")
	}
	if _, err := b.Open([]byte{1, 2}, nil); !errors.Is(err, ErrDecrypt) {
		t.Error("short input must not decrypt")
	}
	other, _ := NewBox(bytes.Repeat([]byte{8}, KeySize))
	if _, err := other.Open(ct, []byte("row-1")); !errors.Is(err, ErrDecrypt) {
		t.Error("wrong key must not decrypt")
	}
}

func TestParseKey(t *testing.T) {
	good := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, KeySize))
	if _, err := ParseKey(good); err != nil {
		t.Error(err)
	}
	if _, err := ParseKey("not base64!"); err == nil {
		t.Error("accepted invalid base64")
	}
	if _, err := ParseKey(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Error("accepted short key")
	}
}

func TestTokens(t *testing.T) {
	a, b := NewToken(), NewToken()
	if a == b || len(a) < 40 {
		t.Errorf("weak tokens %q %q", a, b)
	}
	if !bytes.Equal(Hash(a), Hash(a)) || bytes.Equal(Hash(a), Hash(b)) {
		t.Error("hash not deterministic or collides")
	}
}

func TestPassword(t *testing.T) {
	if _, err := HashPassword("short"); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("short password: %v", err)
	}
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$") {
		t.Errorf("hash format %q", h)
	}
	if ok, err := VerifyPassword(h, "correct horse battery"); !ok || err != nil {
		t.Errorf("correct password rejected: %v", err)
	}
	if ok, _ := VerifyPassword(h, "wrong horse battery"); ok {
		t.Error("wrong password accepted")
	}
	if _, err := VerifyPassword("$bcrypt$xx", "x"); err == nil {
		t.Error("unknown format accepted")
	}
}
