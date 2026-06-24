package shared

import (
	"crypto/ed25519"
	"errors"
	"strconv"
	"strings"
	"time"
)

// AgentCert is the unique identity issued to ONE enrolled agent (one per
// server). The backend's enrollment CA signs it; the agent holds the matching
// private key. The agent proves who it is by presenting this cert and signing
// requests with its key. The cert binds the agent to its tenant, so an agent
// can only ever act within its own tenant.
type AgentCert struct {
	AgentID   string `json:"agent_id"`
	TenantID  string `json:"tenant_id"`
	Name      string `json:"name"`
	PublicKey []byte `json:"public_key"` // the agent's Ed25519 public key
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"`
	Signature []byte `json:"signature"` // CA signature over the fields above
}

// ErrCertExpired is returned by Verify for an expired certificate.
var ErrCertExpired = errors.New("agent certificate expired")

// CertPayload is the canonical signed byte string (exported so the issuer signs
// exactly what Verify checks).
func (c AgentCert) CertPayload() []byte {
	var b strings.Builder
	b.WriteString("warddeck-agent-cert-v1\n")
	b.WriteString(c.AgentID)
	b.WriteByte('\n')
	b.WriteString(c.TenantID)
	b.WriteByte('\n')
	b.WriteString(c.Name)
	b.WriteByte('\n')
	b.WriteString(string(c.PublicKey))
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(c.IssuedAt, 10))
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(c.ExpiresAt, 10))
	return []byte(b.String())
}

// HeartbeatPayload is the canonical message an agent signs (with its own key)
// to prove liveness. Both the agent and the backend build it the same way.
func HeartbeatPayload(agentID string, ts int64) []byte {
	return []byte("warddeck-heartbeat-v1\n" + agentID + "\n" + strconv.FormatInt(ts, 10))
}

// Verify checks the CA signature and expiry.
func (c AgentCert) Verify(caPub ed25519.PublicKey, now time.Time) error {
	if !ed25519.Verify(caPub, c.CertPayload(), c.Signature) {
		return ErrBadSignature
	}
	if now.Unix() > c.ExpiresAt {
		return ErrCertExpired
	}
	return nil
}
