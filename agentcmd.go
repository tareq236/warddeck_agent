package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/warddeck/agent/enroll"
)

// defaultIdentityPath is where the agent stores its credential.
func defaultIdentityPath() string {
	if p := os.Getenv("WARDDECK_AGENT_FILE"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".warddeck", "agent.json")
}

// cmdEnroll redeems a one-time token and saves the agent's unique identity.
func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	backend := fs.String("backend", "http://localhost:8080", "backend base URL")
	token := fs.String("token", "", "one-time enrollment token (from an admin)")
	file := fs.String("file", defaultIdentityPath(), "where to store the agent identity")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *token == "" {
		return fmt.Errorf("--token is required (create one in the panel dashboard)")
	}

	id, err := enroll.NewClient(*backend).Enroll(context.Background(), *token)
	if err != nil {
		return err
	}
	if err := id.Save(*file); err != nil {
		return err
	}
	fmt.Printf("enrolled as agent %s (tenant %s); identity saved to %s\n", id.AgentID, id.Cert.TenantID, *file)
	return nil
}

// cmdHeartbeat sends heartbeats so the backend dashboard shows this agent as
// healthy. With --once it sends a single beat; otherwise it loops.
func cmdHeartbeat(args []string) error {
	fs := flag.NewFlagSet("heartbeat", flag.ContinueOnError)
	file := fs.String("file", defaultIdentityPath(), "agent identity file")
	once := fs.Bool("once", false, "send a single heartbeat and exit")
	interval := fs.Duration("interval", 30*time.Second, "heartbeat interval")
	if err := fs.Parse(args); err != nil {
		return err
	}

	id, err := enroll.Load(*file)
	if err != nil {
		return fmt.Errorf("load identity (run `agent enroll` first?): %w", err)
	}
	client := enroll.NewClient(id.Backend)
	ctx := context.Background()

	if *once {
		return client.Heartbeat(ctx, id)
	}

	fmt.Printf("agent %s heartbeating to %s every %s\n", id.AgentID, id.Backend, *interval)
	for {
		if err := client.Heartbeat(ctx, id); err != nil {
			fmt.Fprintln(os.Stderr, "heartbeat failed:", err)
		}
		time.Sleep(*interval)
	}
}
