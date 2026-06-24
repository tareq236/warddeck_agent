package shared

import (
	"regexp"
	"strings"
)

// IsBlocked reports whether a command is on the hard BLOCKED denylist — a
// catastrophic, effectively-never-legitimate command that must NEVER run,
// regardless of any approval (CLAUDE.md). This single function is the canonical
// denylist: the backend guard AND the agent both call it, so the rule is
// enforced on both sides (defense in depth).
func IsBlocked(command string) (blocked bool, reason string) {
	// Scan each chunk independently so a catastrophic command nested in a
	// substitution ($(...), `...`) or after an operator (; && |) is caught,
	// without an `rm` in one chunk borrowing a "/" target from the next.
	for _, chunk := range splitForScan(command) {
		if dangerousRm(strings.Fields(chunk)) {
			return true, "recursive forced rm of a root/home path"
		}
	}
	for _, rule := range blockedPatterns {
		if rule.re.MatchString(command) {
			return true, rule.reason
		}
	}
	return false, ""
}

// scanSplit splits on shell command separators.
var scanSplit = regexp.MustCompile(`[;|&\n]+`)

// scanPunct turns substitution/group punctuation into separators so nested
// commands become their own chunks.
var scanPunct = strings.NewReplacer("$(", ";", "`", ";", ")", ";", "{", ";", "}", ";")

func splitForScan(command string) []string {
	return scanSplit.Split(scanPunct.Replace(command), -1)
}

type blockRule struct {
	re     *regexp.Regexp
	reason string
}

var blockedPatterns = []blockRule{
	{regexp.MustCompile(`(?i)\bmkfs(\.\w+)?\b`), "filesystem creation (mkfs)"},
	{regexp.MustCompile(`(?i)\bwipefs\b`), "filesystem signature wipe (wipefs)"},
	{regexp.MustCompile(`(?i)\bdd\b[^|;&]*\bof=/dev/`), "dd writing to a device"},
	{regexp.MustCompile(`(?i)>\s*/dev/(sd|nvme|hd|vd|disk|mapper|loop|md|xvd)`), "redirect to a raw disk device"},
	{regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`), "fork bomb"},
}

// catastrophicTargets are paths whose recursive forced deletion is unrecoverable.
var catastrophicTargets = map[string]bool{
	"/": true, "/*": true, "~": true, "~/": true, "*": true, ".": true,
	"/etc": true, "/usr": true, "/var": true, "/bin": true, "/sbin": true,
	"/lib": true, "/lib64": true, "/boot": true, "/home": true, "/root": true,
	"/dev": true, "/proc": true, "/sys": true,
}

// dangerousRm detects an `rm` that recursively force-deletes a catastrophic
// target, or uses --no-preserve-root. Tokenization is approximate (it does not
// fully parse quotes) — acceptable for a defense-in-depth net.
func dangerousRm(tokens []string) bool {
	for i, t := range tokens {
		if blockBase(t) != "rm" {
			continue
		}
		recursive, force, danger, noPreserve := false, false, false, false
		for _, a := range tokens[i+1:] {
			switch {
			case a == "--no-preserve-root":
				noPreserve = true
			case a == "--recursive":
				recursive = true
			case a == "--force":
				force = true
			case strings.HasPrefix(a, "--"):
				// other long option
			case strings.HasPrefix(a, "-"):
				if strings.ContainsAny(a, "rR") {
					recursive = true
				}
				if strings.Contains(a, "f") {
					force = true
				}
			default:
				if catastrophicTargets[strings.TrimRight(a, "/")] || catastrophicTargets[a] {
					danger = true
				}
			}
		}
		if noPreserve {
			return true
		}
		if recursive && force && danger {
			return true
		}
	}
	return false
}

// blockBase returns the bare command name (strips a path and a leading
// backslash, e.g. /bin/rm or \rm -> rm).
func blockBase(tok string) string {
	tok = strings.TrimPrefix(tok, `\`)
	if i := strings.LastIndexByte(tok, '/'); i >= 0 {
		tok = tok[i+1:]
	}
	return tok
}
