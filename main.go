// Command agent is the Warddeck "hands": a terminal command executor that runs
// on the USER server. It runs a single proposed command and reports the result
// as structured JSON.
//
// It MUST run as a non-root user and makes no security decisions beyond a hard
// local denylist; real classification happens in the backend command guard.
// Networking and signed-command verification are not wired yet — for now it
// reads a command from the CLI or stdin.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/warddeck/agent/executor"
	"github.com/warddeck/shared"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	// Invariant: the agent runs NON-ROOT (CLAUDE.md). Refuse to start as root.
	if isRoot() {
		return fmt.Errorf("refusing to run as root; the agent must run as a non-root user")
	}

	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage()
		return nil
	}

	switch args[0] {
	case "enroll":
		return cmdEnroll(args[1:])
	case "heartbeat":
		return cmdHeartbeat(args[1:])
	case "listen":
		return cmdListen(args[1:])
	case "run":
		// handled below
	default:
		usage()
		return fmt.Errorf("unknown command %q", args[0])
	}

	cmdArgs, timeoutSec, err := parseRunArgs(args[1:])
	if err != nil {
		return err
	}
	command, err := readCommand(cmdArgs, stdin)
	if err != nil {
		return err
	}

	res := executor.New().Execute(context.Background(), shared.CommandRequest{
		Command:        command,
		TimeoutSeconds: timeoutSec,
	})

	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

// parseRunArgs pulls leading options (currently --timeout) off the args; the
// remainder is the command. Use "--" to end option parsing explicitly.
func parseRunArgs(args []string) (cmdArgs []string, timeoutSec int, err error) {
	i := 0
	for i < len(args) {
		a := args[i]
		switch {
		case a == "--":
			i++
			return args[i:], timeoutSec, nil
		case a == "--timeout":
			if i+1 >= len(args) {
				return nil, 0, fmt.Errorf("--timeout needs a value (seconds)")
			}
			timeoutSec, err = parseTimeout(args[i+1])
			if err != nil {
				return nil, 0, err
			}
			i += 2
		case strings.HasPrefix(a, "--timeout="):
			timeoutSec, err = parseTimeout(strings.TrimPrefix(a, "--timeout="))
			if err != nil {
				return nil, 0, err
			}
			i++
		default:
			return args[i:], timeoutSec, nil
		}
	}
	return args[i:], timeoutSec, nil
}

func parseTimeout(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid --timeout %q (want a non-negative integer of seconds)", s)
	}
	return n, nil
}

// readCommand takes the command from the args after "run", or from stdin if
// none were given.
func readCommand(args []string, stdin io.Reader) (string, error) {
	if len(args) > 0 {
		return strings.Join(args, " "), nil
	}
	data, err := io.ReadAll(stdin)
	if err != nil {
		return "", fmt.Errorf("reading command from stdin: %w", err)
	}
	cmd := strings.TrimSpace(string(data))
	if cmd == "" {
		return "", fmt.Errorf("no command given (pass it as args or on stdin)")
	}
	return cmd, nil
}

func usage() {
	fmt.Fprint(os.Stderr, `warddeck agent — terminal command executor (skeleton)

Usage:
  agent run [--timeout N] <command...>   Run the command, print JSON result.
  agent run [--timeout N]                 Read the command from stdin.
  agent enroll --backend URL --token T   Enroll this server, save its identity.
  agent heartbeat [--once]               Send heartbeats so it shows healthy.
  agent listen [--poll T]                Listen for signed commands from backend.

Examples:
  agent run df -h
  agent run --timeout 1 "sleep 5"
  agent enroll --backend http://localhost:8080 --token <token>
  agent heartbeat
  agent listen

`)
}
