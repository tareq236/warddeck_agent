package shared

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"
)

// SignedCommand is a command the backend (brain) has authorized and signed. It
// is the ONLY thing that crosses DOWN to the agent. The agent verifies the
// signature with the backend's public key before running anything — the agent
// makes no security decision of its own (CLAUDE.md, invariants 4 & 5).
//
// The signature covers the exact command, the tenant, a single-use nonce, and
// an expiry, so a signed command cannot be altered, replayed across tenants, or
// used after it expires.
type SignedCommand struct {
	Command   string `json:"command"`
	TenantID  string `json:"tenant_id"`
	Nonce     string `json:"nonce"`
	ExpiresAt int64  `json:"expires_at"` // unix seconds
	Signature []byte `json:"signature"`
}

// Signature verification errors.
var (
	ErrBadSignature = errors.New("signature verification failed")
	ErrExpired      = errors.New("signed command has expired")
)

// NewKeyPair generates an Ed25519 signing key pair. The private key stays in the
// brain; the public key is distributed to agents.
func NewKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// SignCommand authorizes a command for a tenant, valid for ttl, and signs it.
func SignCommand(priv ed25519.PrivateKey, command, tenantID string, ttl time.Duration) SignedCommand {
	sc := SignedCommand{
		Command:   command,
		TenantID:  tenantID,
		Nonce:     newNonce(),
		ExpiresAt: time.Now().Add(ttl).Unix(),
	}
	sc.Signature = ed25519.Sign(priv, sc.payload())
	return sc
}

// Verify checks the signature and expiry against the given public key and clock.
func (sc SignedCommand) Verify(pub ed25519.PublicKey, now time.Time) error {
	if !ed25519.Verify(pub, sc.payload(), sc.Signature) {
		return ErrBadSignature
	}
	if now.Unix() > sc.ExpiresAt {
		return ErrExpired
	}
	return nil
}

// payload is the canonical, unambiguous byte string that gets signed. Newlines
// separate fields so no field can bleed into another.
func (sc SignedCommand) payload() []byte {
	var b strings.Builder
	b.WriteString("warddeck-cmd-v1\n")
	b.WriteString(sc.Command)
	b.WriteByte('\n')
	b.WriteString(sc.TenantID)
	b.WriteByte('\n')
	b.WriteString(sc.Nonce)
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(sc.ExpiresAt, 10))
	return []byte(b.String())
}

func newNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
