package executor

import (
	"context"
	"testing"
	"time"

	"github.com/warddeck/shared"
)

func TestExecuteSignedRunsValidCommand(t *testing.T) {
	pub, priv, _ := shared.NewKeyPair()
	se := NewSigned(pub)

	sc := shared.SignCommand(priv, "echo hello", "acme", time.Minute)
	res := se.ExecuteSigned(context.Background(), sc)

	if res.Blocked {
		t.Fatalf("valid signed command should run: %s", res.Error)
	}
	if res.ExitCode != 0 {
		t.Errorf("exit code = %d, want 0", res.ExitCode)
	}
}

func TestExecuteSignedRejectsTampered(t *testing.T) {
	pub, priv, _ := shared.NewKeyPair()
	se := NewSigned(pub)

	sc := shared.SignCommand(priv, "echo hello", "acme", time.Minute)
	sc.Command = "echo gotcha" // tamper after signing
	res := se.ExecuteSigned(context.Background(), sc)

	if !res.Blocked {
		t.Fatal("tampered command must be rejected, not run")
	}
}

func TestExecuteSignedRejectsWrongKey(t *testing.T) {
	pub, _, _ := shared.NewKeyPair()
	_, otherPriv, _ := shared.NewKeyPair()
	se := NewSigned(pub)

	sc := shared.SignCommand(otherPriv, "echo hello", "acme", time.Minute)
	if res := se.ExecuteSigned(context.Background(), sc); !res.Blocked {
		t.Fatal("command signed by the wrong key must be rejected")
	}
}

func TestExecuteSignedRejectsReplay(t *testing.T) {
	pub, priv, _ := shared.NewKeyPair()
	se := NewSigned(pub)

	sc := shared.SignCommand(priv, "echo hello", "acme", time.Minute)
	if res := se.ExecuteSigned(context.Background(), sc); res.Blocked {
		t.Fatalf("first run should succeed: %s", res.Error)
	}
	// Same signed command (same nonce) replayed -> rejected.
	if res := se.ExecuteSigned(context.Background(), sc); !res.Blocked {
		t.Fatal("replayed command (reused nonce) must be rejected")
	}
}

func TestExecuteSignedStillEnforcesDenylist(t *testing.T) {
	pub, priv, _ := shared.NewKeyPair()
	se := NewSigned(pub)

	// Even a validly signed catastrophic command is blocked (defense in depth).
	sc := shared.SignCommand(priv, "rm -rf /", "acme", time.Minute)
	res := se.ExecuteSigned(context.Background(), sc)
	if !res.Blocked {
		t.Fatal("signed BLOCKED command must still be refused by the agent denylist")
	}
}
