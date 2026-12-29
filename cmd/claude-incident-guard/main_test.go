package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/JakebotLabs/claude-incident-guard/internal/guard"
)

func buildTestBinary(t *testing.T) string {
	t.Helper()
	exe := "claude-incident-guard"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	out := filepath.Join(t.TempDir(), exe)
	cmd := exec.Command("go", "build", "-o", out, ".")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(b))
	}
	return out
}

func runSubprocess(t *testing.T, bin, stdin string, extraEnv ...string) string {
	t.Helper()
	cmd := exec.Command(bin)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Env = append(os.Environ(), extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("binary exited %v; stderr=%s", err, stderr.String())
	}
	return strings.TrimSpace(stdout.String())
}

func TestSubprocessDispatch(t *testing.T) {
	bin := buildTestBinary(t)
	cacheDir := t.TempDir()

	if got := runSubprocess(t, bin, ""); got != "{}" {
		t.Fatalf("empty stdin got %q, want {}", got)
	}
	if got := runSubprocess(t, bin, "not json {{{"); got != "{}" {
		t.Fatalf("invalid json got %q, want {}", got)
	}
	if got := runSubprocess(t, bin, `{"hook_event_name":"WeirdNewEvent"} trailing`); got != "{}" {
		t.Fatalf("trailing garbage got %q, want {}", got)
	}
	if got := runSubprocess(t, bin, `[]`); got != "{}" {
		t.Fatalf("array root got %q, want {}", got)
	}
	if got := runSubprocess(t, bin, `{"hook_event_name":"WeirdNewEvent"}`); got != "{}" {
		t.Fatalf("unknown event got %q, want {}", got)
	}

	payload, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "git push origin main"},
	})
	for _, envPair := range []string{"INCIDENT_GUARD_DISABLE=1", "BRAIN_HEALTH_DISABLE_GUARD=1"} {
		got := runSubprocess(t, bin, string(payload), "XDG_CACHE_HOME="+cacheDir, envPair)
		if got != "{}" {
			t.Fatalf("%s got %q, want {}", envPair, got)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"incidents":[{"name":"Elevated errors on Claude Sonnet 4.6","impact":"major","shortlink":"https://stspg.io/s46"}]}`))
	}))
	defer srv.Close()

	startOut := runSubprocess(
		t, bin,
		`{"hook_event_name":"SessionStart","model":"claude-sonnet-4-6"}`,
		"XDG_CACHE_HOME="+cacheDir,
		"INCIDENT_GUARD_UNRESOLVED_URL="+srv.URL,
		"INCIDENT_GUARD_DISABLE=",
		"BRAIN_HEALTH_DISABLE_GUARD=",
	)
	if !strings.Contains(startOut, "CLAUDE INCIDENT GUARD WARNING") || !strings.Contains(startOut, "sonnet 4.6") {
		t.Fatalf("subprocess SessionStart got %s", startOut)
	}

	denyOut := runSubprocess(
		t, bin,
		string(payload),
		"XDG_CACHE_HOME="+cacheDir,
		"INCIDENT_GUARD_UNRESOLVED_URL="+srv.URL,
		"INCIDENT_GUARD_DISABLE=",
		"BRAIN_HEALTH_DISABLE_GUARD=",
	)
	if !strings.Contains(denyOut, `"permissionDecision":"deny"`) || !strings.Contains(denyOut, "https://stspg.io/s46") {
		t.Fatalf("subprocess PreToolUse got %s", denyOut)
	}
}

func TestRunEndToEndWithHTTPServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"incidents":[{"name":"Elevated errors on Claude Opus 4.7","impact":"major","started_at":"2026-06-08T00:00:00Z","shortlink":"https://stspg.io/abc"}]}`))
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	cfg := &guard.Config{
		UnresolvedURL: srv.URL,
		Getenv: func(k string) string {
			if k == "XDG_CACHE_HOME" {
				return cacheDir
			}
			return ""
		},
	}

	// SessionStart persists model and returns warning context.
	var out1, err1 bytes.Buffer
	rc := guard.Run(
		strings.NewReader(`{"hook_event_name":"SessionStart","model":"claude-opus-4-7"}`),
		&out1, &err1, cfg,
	)
	if rc != 0 || !strings.Contains(out1.String(), "CLAUDE INCIDENT GUARD WARNING") {
		t.Fatalf("SessionStart rc=%d out=%s", rc, out1.String())
	}

	// PreToolUse denies git push for Opus 4.7.
	var out2, err2 bytes.Buffer
	rc = guard.Run(
		strings.NewReader(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push origin main"}}`),
		&out2, &err2, cfg,
	)
	if rc != 0 || !strings.Contains(out2.String(), `"permissionDecision":"deny"`) {
		t.Fatalf("PreToolUse rc=%d out=%s", rc, out2.String())
	}
}
