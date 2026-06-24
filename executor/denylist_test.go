package executor

import (
	"context"
	"testing"

	"github.com/warddeck/shared"
)

// The agent enforces the SAME shared denylist as the backend (defense in depth).
// These tests confirm a blocked command never runs via the executor.

func TestExecuteBlocksDenylistedCommandWithoutRunning(t *testing.T) {
	res := New().Execute(context.Background(), shared.CommandRequest{Command: "rm -rf /"})

	if !res.Blocked {
		t.Fatal("expected Blocked = true")
	}
	if res.ExitCode != -1 {
		t.Errorf("exit code = %d, want -1 for a blocked command", res.ExitCode)
	}
	if res.Error == "" {
		t.Error("expected a denylist error message")
	}
}

func TestExecuteAllowsScopedRm(t *testing.T) {
	// A scoped rm is NOT on the hard denylist (the guard would classify it
	// DANGER; only catastrophic targets are blocked outright).
	res := New().Execute(context.Background(), shared.CommandRequest{Command: "rm -rf ./does-not-exist-xyz"})
	if res.Blocked {
		t.Errorf("scoped rm should not be hard-blocked: %s", res.Error)
	}
}
