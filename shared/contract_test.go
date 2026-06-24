package shared

import (
	"encoding/json"
	"testing"
)

func TestCommandResultJSONRoundTrip(t *testing.T) {
	in := CommandResult{
		Command:    "df -h",
		Stdout:     "Filesystem ...",
		ExitCode:   0,
		DurationMs: 12,
	}

	data, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var out CommandResult
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out != in {
		t.Errorf("round trip mismatch:\n got %+v\nwant %+v", out, in)
	}
}

func TestCommandResultOmitsEmptyError(t *testing.T) {
	data, err := json.Marshal(CommandResult{Command: "ls"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if got := string(data); contains(got, `"error"`) {
		t.Errorf("expected empty error to be omitted, got %s", got)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
