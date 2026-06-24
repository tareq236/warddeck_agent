package main

import "os"

// isRoot reports whether the process is running with root privileges. On
// non-Unix platforms Geteuid returns -1, which is correctly treated as not root.
func isRoot() bool {
	return os.Geteuid() == 0
}
