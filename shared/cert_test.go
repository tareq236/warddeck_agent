package shared

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"
)

// issue is a tiny test helper mimicking the CA signing a cert.
func issue(t *testing.T, caPriv ed25519.PrivateKey, c AgentCert) AgentCert {
	t.Helper()
	c.Signature = ed25519.Sign(caPriv, c.CertPayload())
	return c
}

func TestAgentCertVerify(t *testing.T) {
	caPub, caPriv, _ := NewKeyPair()
	agentPub, _, _ := NewKeyPair()

	cert := issue(t, caPriv, AgentCert{
		AgentID: "a1", TenantID: "acme", Name: "web-1", PublicKey: agentPub,
		IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	if err := cert.Verify(caPub, time.Now()); err != nil {
		t.Fatalf("valid cert should verify: %v", err)
	}
}

func TestAgentCertRejectsTamper(t *testing.T) {
	caPub, caPriv, _ := NewKeyPair()
	agentPub, _, _ := NewKeyPair()
	cert := issue(t, caPriv, AgentCert{
		AgentID: "a1", TenantID: "acme", PublicKey: agentPub,
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	})
	cert.TenantID = "evil" // tamper: try to switch tenant
	if err := cert.Verify(caPub, time.Now()); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}

func TestAgentCertRejectsWrongCA(t *testing.T) {
	_, caPriv, _ := NewKeyPair()
	otherCAPub, _, _ := NewKeyPair()
	agentPub, _, _ := NewKeyPair()
	cert := issue(t, caPriv, AgentCert{AgentID: "a1", TenantID: "acme", PublicKey: agentPub,
		ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if err := cert.Verify(otherCAPub, time.Now()); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}

func TestAgentCertExpiry(t *testing.T) {
	caPub, caPriv, _ := NewKeyPair()
	agentPub, _, _ := NewKeyPair()
	cert := issue(t, caPriv, AgentCert{AgentID: "a1", TenantID: "acme", PublicKey: agentPub,
		IssuedAt: time.Now().Add(-2 * time.Hour).Unix(), ExpiresAt: time.Now().Add(-time.Hour).Unix()})
	if err := cert.Verify(caPub, time.Now()); !errors.Is(err, ErrCertExpired) {
		t.Fatalf("got %v, want ErrCertExpired", err)
	}
}
