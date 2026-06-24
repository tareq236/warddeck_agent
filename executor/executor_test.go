package executor

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/warddeck/shared"
)

func TestExecuteCapturesStdoutAndExitZero(t *testing.T) {
	res := New().Execute(context.Background(), shared.CommandRequest{Command: "echo hello"})

	if res.ExitCode != 0 {
		t.Fatalf("exit code = %d, want 0 (err=%q stderr=%q)", res.ExitCode, res.Error, res.Stderr)
	}
	if strings.TrimSpace(res.Stdout) != "hello" {
		t.Errorf("stdout = %q, want %q", res.Stdout, "hello")
	}
	if res.Blocked || res.TimedOut {
		t.Errorf("unexpected blocked=%v timedOut=%v", res.Blocked, res.TimedOut)
	}
}

func TestExecuteReportsNonZeroExitAndStderr(t *testing.T) {
	res := New().Execute(context.Background(), shared.CommandRequest{
		Command: "echo oops 1>&2; exit 3",
	})

	if res.ExitCode != 3 {
		t.Errorf("exit code = %d, want 3", res.ExitCode)
	}
	if !strings.Contains(res.Stderr, "oops") {
		t.Errorf("stderr = %q, want it to contain %q", res.Stderr, "oops")
	}
	// A non-zero exit is a result, not an execution error.
	if res.Error != "" {
		t.Errorf("Error = %q, want empty for a command that ran", res.Error)
	}
}

func TestExecuteTimesOut(t *testing.T) {
	e := New()
	start := time.Now()
	res := e.Execute(context.Background(), shared.CommandRequest{
		Command:        "sleep 5",
		TimeoutSeconds: 1,
	})
	elapsed := time.Since(start)

	if !res.TimedOut {
		t.Errorf("TimedOut = false, want true")
	}
	if res.ExitCode != -1 {
		t.Errorf("exit code = %d, want -1 on timeout", res.ExitCode)
	}
	if elapsed > 3*time.Second {
		t.Errorf("execution took %v, expected to be killed near the 1s timeout", elapsed)
	}
}

func TestExecuteTruncatesLargeOutput(t *testing.T) {
	e := New()
	e.MaxOutputBytes = 64 // tiny cap for the test

	res := e.Execute(context.Background(), shared.CommandRequest{
		// 10000 'x' characters, far above the cap.
		Command: "printf 'x%.0s' $(seq 1 10000)",
	})

	if !res.Truncated {
		t.Errorf("Truncated = false, want true")
	}
	if len(res.Stdout) > e.MaxOutputBytes {
		t.Errorf("captured %d bytes, want <= cap %d", len(res.Stdout), e.MaxOutputBytes)
	}
}

func TestExecuteRefusesEmptyCommand(t *testing.T) {
	res := New().Execute(context.Background(), shared.CommandRequest{Command: "   "})
	if res.Error == "" {
		t.Error("expected an error for an empty command")
	}
	if res.ExitCode != -1 {
		t.Errorf("exit code = %d, want -1", res.ExitCode)
	}
}
