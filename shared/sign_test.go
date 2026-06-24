package shared

import (
	"errors"
	"testing"
	"time"
)

func TestSignAndVerify(t *testing.T) {
	pub, priv, _ := NewKeyPair()
	sc := SignCommand(priv, "systemctl restart nginx", "acme", time.Minute)

	if err := sc.Verify(pub, time.Now()); err != nil {
		t.Fatalf("valid signature should verify: %v", err)
	}
}

func TestVerifyRejectsTamperedCommand(t *testing.T) {
	pub, priv, _ := NewKeyPair()
	sc := SignCommand(priv, "systemctl restart nginx", "acme", time.Minute)

	sc.Command = "rm -rf /" // tamper after signing
	if err := sc.Verify(pub, time.Now()); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered command: got %v, want ErrBadSignature", err)
	}
}

func TestVerifyRejectsTamperedTenant(t *testing.T) {
	pub, priv, _ := NewKeyPair()
	sc := SignCommand(priv, "uptime", "acme", time.Minute)

	sc.TenantID = "evil-corp"
	if err := sc.Verify(pub, time.Now()); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered tenant: got %v, want ErrBadSignature", err)
	}
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	_, priv, _ := NewKeyPair()
	otherPub, _, _ := NewKeyPair()
	sc := SignCommand(priv, "uptime", "acme", time.Minute)

	if err := sc.Verify(otherPub, time.Now()); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("wrong key: got %v, want ErrBadSignature", err)
	}
}

func TestVerifyRejectsExpired(t *testing.T) {
	pub, priv, _ := NewKeyPair()
	sc := SignCommand(priv, "uptime", "acme", time.Minute)

	later := time.Now().Add(2 * time.Minute)
	if err := sc.Verify(pub, later); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: got %v, want ErrExpired", err)
	}
}
