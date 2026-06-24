package main

import (
	"context"
	"crypto/ed25519"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/warddeck/agent/enroll"
	"github.com/warddeck/agent/executor"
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

// cmdListen starts the main agent execution loop. It periodically heartbeats in
// the background, and polls the backend for pending tasks to run in the foreground.
func cmdListen(args []string) error {
	fs := flag.NewFlagSet("listen", flag.ContinueOnError)
	file := fs.String("file", defaultIdentityPath(), "agent identity file")
	pollInterval := fs.Duration("poll", 2*time.Second, "polling interval for tasks")
	heartbeatInterval := fs.Duration("heartbeat", 30*time.Second, "heartbeat interval")
	if err := fs.Parse(args); err != nil {
		return err
	}

	id, err := enroll.Load(*file)
	if err != nil {
		return fmt.Errorf("load identity (run `agent enroll` first?): %w", err)
	}

	client := enroll.NewClient(id.Backend)
	ctx := context.Background()

	// Start periodic heartbeats in the background
	go func() {
		for {
			if err := client.Heartbeat(ctx, id); err != nil {
				fmt.Fprintln(os.Stderr, "heartbeat error:", err)
			}
			time.Sleep(*heartbeatInterval)
		}
	}()

	fmt.Printf("agent %s listening to %s (polling every %s)\n", id.AgentID, id.Backend, *pollInterval)
	exec := executor.NewSigned(ed25519.PublicKey(id.CAPublicKey))

	for {
		task, err := client.PollTasks(ctx, id)
		if err != nil {
			fmt.Fprintln(os.Stderr, "poll error:", err)
			time.Sleep(5 * time.Second) // backoff on error
			continue
		}
		if task != nil {
			fmt.Printf("received task %s: %s\n", task.TaskID, task.Command.Command)
			res := exec.ExecuteSigned(ctx, task.Command)
			fmt.Printf("task %s completed (exit=%d). submitting result...\n", task.TaskID, res.ExitCode)
			if err := client.SubmitResult(ctx, id, task.TaskID, res); err != nil {
				fmt.Fprintln(os.Stderr, "result submission failed:", err)
			} else {
				fmt.Printf("result for task %s submitted successfully.\n", task.TaskID)
			}
			// Immediately poll again for back-to-back command speed
			continue
		}
		time.Sleep(*pollInterval)
	}
}
