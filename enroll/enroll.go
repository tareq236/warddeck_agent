// Package enroll is the AGENT side of enrollment. The agent generates its own
// Ed25519 key pair (the private key NEVER leaves the agent), redeems a one-time
// token with the backend, and stores the resulting CA-signed certificate as its
// durable identity. It then proves liveness with signed heartbeats.
package enroll

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/warddeck/shared"
)

// Identity is the agent's persisted credential. The private key is its own
// secret; the cert is the backend CA's signed statement of who it is.
type Identity struct {
	Backend     string           `json:"backend"`
	AgentID     string           `json:"agent_id"`
	PrivateKey  []byte           `json:"private_key"` // Ed25519 private key
	CAPublicKey []byte           `json:"ca_public_key"`
	Cert        shared.AgentCert `json:"cert"`
}

// --- wire DTOs (mirror the backend HTTP API) ---

type enrollReq struct {
	Token     string `json:"token"`
	PublicKey []byte `json:"public_key"`
}

type enrollResp struct {
	AgentID     string           `json:"agent_id"`
	Cert        shared.AgentCert `json:"cert"`
	CAPublicKey []byte           `json:"ca_public_key"`
}

type heartbeatReq struct {
	Cert      shared.AgentCert `json:"cert"`
	Timestamp int64            `json:"timestamp"`
	Signature []byte           `json:"signature"`
}

type PollTasksResp struct {
	TaskID  string               `json:"task_id"`
	Command shared.SignedCommand `json:"command"`
}

type AgentResultReq struct {
	Cert      shared.AgentCert     `json:"cert"`
	Timestamp int64                `json:"timestamp"`
	TaskID    string               `json:"task_id"`
	Result    shared.CommandResult `json:"result"`
	Signature []byte               `json:"signature"`
}

// Client talks to the backend.
type Client struct {
	Backend string
	HTTP    *http.Client
}

// NewClient returns a client for the given backend base URL.
func NewClient(backend string) *Client {
	return &Client{Backend: backend, HTTP: &http.Client{Timeout: 15 * time.Second}}
}

// Enroll generates a fresh key pair, redeems the token, and returns the agent's
// new Identity. It also sanity-checks the issued cert against the CA key.
func (c *Client) Enroll(ctx context.Context, token string) (*Identity, error) {
	pub, priv, err := shared.NewKeyPair()
	if err != nil {
		return nil, err
	}

	var resp enrollResp
	if err := c.postJSON(ctx, "/api/agent/enroll", enrollReq{Token: token, PublicKey: pub}, &resp); err != nil {
		return nil, err
	}

	id := &Identity{
		Backend:     c.Backend,
		AgentID:     resp.AgentID,
		PrivateKey:  priv,
		CAPublicKey: resp.CAPublicKey,
		Cert:        resp.Cert,
	}
	if err := id.Cert.Verify(ed25519.PublicKey(id.CAPublicKey), time.Now()); err != nil {
		return nil, fmt.Errorf("backend returned an invalid certificate: %w", err)
	}
	return id, nil
}

// Heartbeat sends one signed heartbeat for the identity.
func (c *Client) Heartbeat(ctx context.Context, id *Identity) error {
	ts := time.Now().Unix()
	sig := ed25519.Sign(ed25519.PrivateKey(id.PrivateKey), shared.HeartbeatPayload(id.AgentID, ts))
	return c.postJSON(ctx, "/api/agent/heartbeat", heartbeatReq{Cert: id.Cert, Timestamp: ts, Signature: sig}, nil)
}

// PollTasks polls the backend for pending signed commands.
func (c *Client) PollTasks(ctx context.Context, id *Identity) (*PollTasksResp, error) {
	ts := time.Now().Unix()
	payload := []byte(fmt.Sprintf("poll-tasks|%s|%d", id.AgentID, ts))
	sig := ed25519.Sign(ed25519.PrivateKey(id.PrivateKey), payload)

	var resp PollTasksResp
	err := c.postJSON(ctx, "/api/agent/tasks/poll", heartbeatReq{Cert: id.Cert, Timestamp: ts, Signature: sig}, &resp)
	if err != nil {
		return nil, err
	}
	if resp.TaskID == "" {
		return nil, nil
	}
	return &resp, nil
}

// SubmitResult sends the CommandResult for a finished task to the backend.
func (c *Client) SubmitResult(ctx context.Context, id *Identity, taskID string, result shared.CommandResult) error {
	ts := time.Now().Unix()
	payload := []byte(fmt.Sprintf("task-result|%s|%d|%s|%d", id.AgentID, ts, taskID, result.ExitCode))
	sig := ed25519.Sign(ed25519.PrivateKey(id.PrivateKey), payload)

	req := AgentResultReq{
		Cert:      id.Cert,
		Timestamp: ts,
		TaskID:    taskID,
		Result:    result,
		Signature: sig,
	}
	return c.postJSON(ctx, "/api/agent/tasks/result", req, nil)
}

// postJSON posts body and, if out != nil, decodes the JSON response into it.
func (c *Client) postJSON(ctx context.Context, path string, body, out any) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Backend+path, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s -> HTTP %d: %s", path, resp.StatusCode, bytes.TrimSpace(data))
	}
	if resp.StatusCode == http.StatusNoContent || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Save writes the identity to path with owner-only permissions (it holds a
// private key).
func (id *Identity) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// Load reads an identity from path.
func Load(path string) (*Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := json.Unmarshal(data, &id); err != nil {
		return nil, err
	}
	return &id, nil
}
