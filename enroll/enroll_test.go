package enroll

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/warddeck/shared"
)

// fakeBackend mimics the backend's enroll + heartbeat endpoints with a real CA,
// so the agent client is exercised end to end without the actual backend.
func fakeBackend(t *testing.T) (*httptest.Server, *int) {
	t.Helper()
	caPub, caPriv, _ := shared.NewKeyPair()
	heartbeats := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/api/agent/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req enrollReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.PublicKey) != ed25519.PublicKeySize {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		now := time.Now()
		cert := shared.AgentCert{
			AgentID: "agent-1", TenantID: "acme", Name: "web-1",
			PublicKey: req.PublicKey, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(),
		}
		cert.Signature = ed25519.Sign(caPriv, cert.CertPayload())
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(enrollResp{AgentID: "agent-1", Cert: cert, CAPublicKey: caPub})
	})
	mux.HandleFunc("/api/agent/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var req heartbeatReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		// Verify exactly as the real backend does.
		if err := req.Cert.Verify(caPub, time.Now()); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !ed25519.Verify(ed25519.PublicKey(req.Cert.PublicKey),
			shared.HeartbeatPayload(req.Cert.AgentID, req.Timestamp), req.Signature) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		heartbeats++
		w.WriteHeader(http.StatusNoContent)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &heartbeats
}

func TestEnrollThenHeartbeatRoundTrip(t *testing.T) {
	srv, beats := fakeBackend(t)
	c := NewClient(srv.URL)

	id, err := c.Enroll(context.Background(), "tok")
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if id.AgentID != "agent-1" || id.Cert.TenantID != "acme" {
		t.Errorf("unexpected identity: %+v", id)
	}
	if len(id.PrivateKey) != ed25519.PrivateKeySize {
		t.Errorf("expected a private key to be generated")
	}

	if err := c.Heartbeat(context.Background(), id); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if *beats != 1 {
		t.Errorf("backend saw %d heartbeats, want 1", *beats)
	}
}

func TestSaveAndLoadIdentity(t *testing.T) {
	srv, _ := fakeBackend(t)
	id, err := NewClient(srv.URL).Enroll(context.Background(), "tok")
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "agent.json")
	if err := id.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AgentID != id.AgentID || string(loaded.PrivateKey) != string(id.PrivateKey) {
		t.Error("loaded identity does not match saved identity")
	}
	// A heartbeat works with the reloaded identity (key survived the round trip).
	if err := NewClient(loaded.Backend).Heartbeat(context.Background(), loaded); err != nil {
		t.Errorf("heartbeat with loaded identity: %v", err)
	}
}

func TestEnrollRejectsServerError(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"invalid token"}`, http.StatusUnauthorized)
	}))
	defer bad.Close()

	if _, err := NewClient(bad.URL).Enroll(context.Background(), "nope"); err == nil {
		t.Fatal("expected an error for a rejected enrollment")
	}
}
