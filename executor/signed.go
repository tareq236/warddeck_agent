package executor

import (
	"context"
	"crypto/ed25519"
	"sync"
	"time"

	"github.com/warddeck/shared"
)

// SignedExecutor runs ONLY commands that carry a valid signature from the
// backend (the brain). It holds the backend's PUBLIC key — never a private
// secret — and verifies every command before running it. It also rejects
// replays by remembering used nonces, and enforces the shared denylist via the
// underlying Executor.
type SignedExecutor struct {
	pub  ed25519.PublicKey
	exec *Executor

	mu        sync.Mutex
	usedNonce map[string]bool
}

// NewSigned returns a SignedExecutor verifying against pub.
func NewSigned(pub ed25519.PublicKey) *SignedExecutor {
	return &SignedExecutor{pub: pub, exec: New(), usedNonce: map[string]bool{}}
}

// ExecuteSigned verifies the signature and expiry, rejects reused nonces, then
// runs the command. A verification failure returns a result with Blocked set
// and the command NOT run — the agent never runs an unverified command.
func (s *SignedExecutor) ExecuteSigned(ctx context.Context, sc shared.SignedCommand) shared.CommandResult {
	res := shared.CommandResult{Command: sc.Command, ExitCode: -1}

	if err := sc.Verify(s.pub, time.Now()); err != nil {
		res.Blocked = true
		res.Error = "rejected unsigned/invalid command: " + err.Error()
		return res
	}

	// Single-use: a signed command's nonce may be run at most once (replay guard).
	s.mu.Lock()
	if s.usedNonce[sc.Nonce] {
		s.mu.Unlock()
		res.Blocked = true
		res.Error = "rejected replayed command (nonce already used)"
		return res
	}
	s.usedNonce[sc.Nonce] = true
	s.mu.Unlock()

	return s.exec.Execute(ctx, shared.CommandRequest{Command: sc.Command})
}
