// Package secret encrypts values stored in the database (client secrets, TOTP seeds,
// upstream tokens) and generates and hashes random tokens.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// KeySize is the length of the encryption key in bytes (AES-256).
const KeySize = 32

// Box seals and opens values with AES-256-GCM.
type Box struct {
	aead cipher.AEAD
}

// ParseKey decodes a base64 key, as produced by `openssl rand -base64 32`.
func ParseKey(s string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("encryption key: not valid base64: %w", err)
	}
	if len(key) != KeySize {
		return nil, fmt.Errorf("encryption key: want %d bytes, got %d", KeySize, len(key))
	}
	return key, nil
}

// NewBox creates a Box from a 32-byte key.
func NewBox(key []byte) (*Box, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("encryption key: want %d bytes, got %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// Seal encrypts plaintext. additional binds the ciphertext to a context (for example a
// row ID) so it cannot be copied to another row and still decrypt.
func (b *Box) Seal(plaintext, additional []byte) []byte {
	nonce := make([]byte, b.aead.NonceSize())
	rand.Read(nonce)
	return b.aead.Seal(nonce, nonce, plaintext, additional)
}

// ErrDecrypt means the ciphertext was tampered with, or the key or context is wrong.
var ErrDecrypt = errors.New("secret: cannot decrypt value")

// Open decrypts a value produced by Seal with the same additional data.
func (b *Box) Open(ciphertext, additional []byte) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(ciphertext) < n {
		return nil, ErrDecrypt
	}
	plain, err := b.aead.Open(nil, ciphertext[:n], ciphertext[n:], additional)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// tokenBytes is the entropy of generated tokens (256 bits).
const tokenBytes = 32

// NewToken returns a random URL-safe token.
func NewToken() string {
	b := make([]byte, tokenBytes)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Hash returns the SHA-256 of a high-entropy token. Tokens are stored only as hashes,
// so a database leak does not reveal usable credentials. Do not use for passwords.
func Hash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}
