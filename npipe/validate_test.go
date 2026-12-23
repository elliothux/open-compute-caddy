package npipe

import (
	"strings"
	"testing"
)

func TestValidatePipePath(t *testing.T) {
	valid := []string{
		`\\.\pipe\open-compute-admin-1`,
		`\\.\PIPE\open-compute-upstream_abc123`,
		`\\.\Pipe\open-compute-A`,
		`\\.\pipe\open-compute-` + strings.Repeat("a", MaxPipePathLen-len(PipePrefix)),
	}
	for _, path := range valid {
		if err := ValidatePipePath(path); err != nil {
			t.Errorf("ValidatePipePath(%q) unexpected error: %v", path, err)
		}
	}

	invalid := []string{
		"",
		`\\.\pipe\open-compute-`,
		`\\.\pipe\open-compute--bad`,
		`\\.\pipe\open-compute-_bad`,
		`\\.\pipe\open-compute-a\b`,
		`\\.\pipe\open-compute-a/b`,
		`\\.\pipe\open-compute-a..b`,
		`\\.\pipe\open-compute-a.b`,
		`\\.\pipe\open-compute-a:0`,
		`\\.\pipe\open-compute-a b`,
		"\\\\.\\pipe\\open-compute-a\x00b",
		`\\.\pipe\open-compute-a` + "\n",
		`\\.\pipe\open-compute-` + "ü",
		`\\.\pipe\docker_engine`,
		`\\.\pipe\other`,
		`\\remote\pipe\open-compute-admin-1`,
		`\\?\pipe\open-compute-admin-1`,
		`open-compute-admin-1`,
		`/tmp/open-compute-admin-1.sock`,
		`C:\open-compute-admin-1`,
		`\\.\pipe\open-compute-` + strings.Repeat("a", MaxPipePathLen-len(PipePrefix)+1),
	}
	for _, path := range invalid {
		if err := ValidatePipePath(path); err == nil {
			t.Errorf("ValidatePipePath(%q) succeeded, want error", path)
		}
	}
}
