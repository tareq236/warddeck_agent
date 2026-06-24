// Package executor runs a single shell command and reports a structured result.
//
// It is deliberately "dumb hands": it does NOT classify commands or make
// security decisions beyond a hard local denylist (defense in depth). Real
// READ/WRITE/DANGER/BLOCKED classification happens in the backend command guard
// (see CLAUDE.md). The executor just runs what it is given — and, later, only
// what arrives signed.
package executor

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"

	"github.com/warddeck/shared"
)

const (
	// defaultTimeout bounds how long a command may run unless overridden.
	defaultTimeout = 30 * time.Second
	// defaultMaxOutputBytes caps captured stdout/stderr each, so a chatty or
	// runaway command cannot exhaust memory.
	defaultMaxOutputBytes = 1 << 20 // 1 MiB
	// defaultShell runs the proposed command line.
	defaultShell = "/bin/sh"
)

// Executor runs commands with a timeout and bounded output capture.
type Executor struct {
	Shell          string
	DefaultTimeout time.Duration
	MaxOutputBytes int
}

// New returns an Executor with safe defaults.
func New() *Executor {
	return &Executor{
		Shell:          defaultShell,
		DefaultTimeout: defaultTimeout,
		MaxOutputBytes: defaultMaxOutputBytes,
	}
}

// Execute runs req.Command and returns a structured result. It never returns an
// error: all failure modes (denied, failed to start, timed out, non-zero exit)
// are reported inside CommandResult so callers get a uniform record to log.
func (e *Executor) Execute(ctx context.Context, req shared.CommandRequest) shared.CommandResult {
	res := shared.CommandResult{Command: req.Command, ExitCode: -1}

	cmdStr := strings.TrimSpace(req.Command)
	if cmdStr == "" {
		res.Error = "empty command"
		return res
	}

	// Defense in depth: the agent refuses obviously catastrophic commands even
	// if the backend (or a future bug) tells it to run them. This is the SAME
	// canonical denylist the backend guard enforces (shared.IsBlocked).
	if blocked, reason := shared.IsBlocked(cmdStr); blocked {
		res.Blocked = true
		res.Error = "blocked by local denylist: " + reason
		return res
	}

	timeout := e.DefaultTimeout
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stdout := &capWriter{max: e.MaxOutputBytes}
	stderr := &capWriter{max: e.MaxOutputBytes}

	cmd := exec.CommandContext(ctx, e.Shell, "-c", cmdStr)
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	start := time.Now()
	runErr := cmd.Run()
	res.DurationMs = time.Since(start).Milliseconds()

	res.Stdout = stdout.String()
	res.Stderr = stderr.String()
	res.Truncated = stdout.truncated || stderr.truncated

	if ctx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.Error = "command timed out after " + timeout.String()
		return res
	}

	if runErr == nil {
		res.ExitCode = 0
		return res
	}

	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		// Command ran but exited non-zero — that's a result, not an error.
		res.ExitCode = exitErr.ExitCode()
		return res
	}

	// Failed to start (e.g. shell missing). ExitCode stays -1.
	res.Error = runErr.Error()
	return res
}
