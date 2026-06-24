// Package shared defines the command contract exchanged between the backend
// (the "brain") and the agent (the "hands").
//
// The agent is a terminal command executor: it runs a proposed shell command
// and reports the result. It makes NO classification decisions — that is the
// backend command guard's job (see Classification below and CLAUDE.md). The
// agent's only local safety is a hard denylist (defense in depth).
package shared

// Classification is the verdict the backend command guard assigns to a proposed
// command, in code, BEFORE it runs. It is defined here as part of the contract,
// but ONLY the backend guard sets it — never the agent and never the AI.
type Classification string

const (
	// ClassRead is a known read-only command: runs automatically, no approval.
	ClassRead Classification = "READ"
	// ClassWrite changes state: needs admin approval.
	ClassWrite Classification = "WRITE"
	// ClassDanger is destructive/privileged: needs OTP + approval.
	ClassDanger Classification = "DANGER"
	// ClassBlocked is hard-denied: never runs, regardless of approval.
	ClassBlocked Classification = "BLOCKED"
)

// CommandRequest is a single command for the agent to execute. The agent
// receives this after the backend has already classified and (later) signed it.
type CommandRequest struct {
	// Command is the shell command line to run.
	Command string `json:"command"`
	// TimeoutSeconds optionally overrides the executor's default timeout.
	// Zero means "use the default".
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
}

// CommandResult is what the agent returns after attempting a command. It flows
// UP to the backend.
type CommandResult struct {
	// Command echoes the command line that was attempted.
	Command string `json:"command"`
	// Stdout and Stderr are the captured output (may be truncated; see
	// Truncated).
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	// ExitCode is the process exit status. It is -1 when the command did not
	// run to completion (denied locally, failed to start, or timed out).
	ExitCode int `json:"exit_code"`
	// DurationMs is how long execution took, in milliseconds.
	DurationMs int64 `json:"duration_ms"`
	// TimedOut is true if the command was killed for exceeding its timeout.
	TimedOut bool `json:"timed_out"`
	// Truncated is true if stdout or stderr exceeded the output cap.
	Truncated bool `json:"truncated"`
	// Blocked is true if the agent's local denylist refused the command; it was
	// never executed.
	Blocked bool `json:"blocked"`
	// Error describes an execution-level problem (denied, failed to start). It
	// is empty when the command ran (even if it exited non-zero).
	Error string `json:"error,omitempty"`
}
