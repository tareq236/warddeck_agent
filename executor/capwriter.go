package executor

import "bytes"

// capWriter is an io.Writer that buffers at most max bytes. Writes beyond the
// cap are discarded (not errored), and truncated is set. This keeps output
// capture bounded so a runaway command cannot exhaust memory. It always reports
// the full length as written so the child process is never blocked by a short
// write.
type capWriter struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	remaining := w.max - w.buf.Len()
	if remaining <= 0 {
		w.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		w.buf.Write(p[:remaining])
		w.truncated = true
		return len(p), nil
	}
	return w.buf.Write(p)
}

func (w *capWriter) String() string { return w.buf.String() }
