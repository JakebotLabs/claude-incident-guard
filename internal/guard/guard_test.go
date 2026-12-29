package guard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var (
	incOpus = map[string]any{
		"name":       "Elevated errors on Claude Opus 4.7",
		"impact":     "major",
		"started_at": "2026-06-08T00:00:00Z",
		"shortlink":  "https://stspg.io/abc",
	}
	incSonnet = map[string]any{
		"name":   "Sonnet 4.6 degraded",
		"impact": "minor",
	}
	incHaiku = map[string]any{
		"name":   "Haiku 4.5 elevated errors",
		"impact": "minor",
	}
	incMythosFable = map[string]any{
		"name":      "We've suspended access to Claude Mythos 5 and Claude Fable 5",
		"impact":    "critical",
		"shortlink": "https://stspg.io/mf",
	}
	incPlatform = map[string]any{
		"name":   "Elevated errors on the Claude API",
		"impact": "major",
	}
	incClaudeCode = map[string]any{
		"name":   "Claude Code services issue",
		"impact": "major",
	}
	incUnrelated = map[string]any{
		"name":   "Web dashboard slow loading",
		"impact": "minor",
	}
	incSonnet5 = map[string]any{
		"name":       "Elevated errors on Claude Sonnet 5",
		"impact":     "minor",
		"started_at": "2026-08-04T06:16:33.835Z",
		"shortlink":  "https://stspg.io/f0lj38zvb6qm",
	}
)

type testEnv struct {
	cfg     *Config
	tmpDir  string
	envVars map[string]string
	clock   time.Time
}

func newTestEnv(t *testing.T, incidents []any) (*testEnv, *int32) {
	t.Helper()
	tmp := t.TempDir()
	var calls int32
	te := &testEnv{
		tmpDir: tmp,
		envVars: map[string]string{
			"XDG_CACHE_HOME": tmp,
		},
		clock: time.Date(2026, 12, 29, 18, 0, 0, 0, time.UTC),
	}
	te.cfg = &Config{
		UnresolvedURL: DefaultUnresolvedURL,
		Getenv: func(k string) string {
			return te.envVars[k]
		},
		Now: func() time.Time {
			return te.clock
		},
		FetchJSON: func(url string) (map[string]any, bool) {
			atomic.AddInt32(&calls, 1)
			if incidents == nil {
				return nil, false
			}
			if url == DefaultUnresolvedURL {
				return map[string]any{"incidents": incidents}, true
			}
			return nil, false
		},
	}
	return te, &calls
}

func preToolUsePayload(cmd string) map[string]any {
	return map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input": map[string]any{
			"command": cmd,
		},
	}
}

func writeTranscript(t *testing.T, path string, modelIDs []string, trailing ...string) string {
	t.Helper()
	var lines []string
	for _, mid := range modelIDs {
		b, err := json.Marshal(map[string]any{
			"type": "assistant",
			"message": map[string]any{
				"role":    "assistant",
				"model":   mid,
				"content": []any{},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(b))
	}
	lines = append(lines, trailing...)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFamilyFromModelString(t *testing.T) {
	cases := []struct {
		val  any
		want string
	}{
		{"claude-opus-4-8", "opus"},
		{"claude-sonnet-4-6", "sonnet"},
		{"claude-haiku-4-5", "haiku"},
		{"claude-fable-5", "fable"},
		{"claude-mythos-5", "mythos"},
		{"opus", "opus"},
		{"Claude Opus 4.8", "opus"},
		{"gpt-5.4", ""},
		{"", ""},
		{nil, ""},
		{42, ""},
	}
	for _, tc := range cases {
		if got := FamilyFromModelString(tc.val); got != tc.want {
			t.Errorf("FamilyFromModelString(%#v) = %q, want %q", tc.val, got, tc.want)
		}
	}
}

func TestModelToStringThenFamily(t *testing.T) {
	cases := []struct {
		val  any
		want string
	}{
		{"claude-opus-4-8", "opus"},
		{map[string]any{"id": "claude-sonnet-4-6"}, "sonnet"},
		{map[string]any{"display_name": "Claude Haiku 4.5"}, "haiku"},
		{map[string]any{"model": "claude-opus-4-8"}, "opus"},
		{map[string]any{"name": "claude-fable-5"}, "fable"},
		{map[string]any{"unrelated": "x"}, ""},
		{12345, ""},
	}
	for _, tc := range cases {
		if got := FamilyFromModelString(ModelToString(tc.val)); got != tc.want {
			t.Errorf("FamilyFromModelString(ModelToString(%#v)) = %q, want %q", tc.val, got, tc.want)
		}
	}
}

func TestParseModelString(t *testing.T) {
	cases := []struct {
		val     any
		wantFam string
		wantVer string
	}{
		{"claude-fable-5", "fable", "5"},
		{"claude-opus-5", "opus", "5"},
		{"claude-sonnet-5", "sonnet", "5"},
		{"claude-mythos-5", "mythos", "5"},
		{"claude-opus-4-8", "opus", "4.8"},
		{"claude-sonnet-4-6", "sonnet", "4.6"},
		{"claude-haiku-4-5-20251001", "haiku", "4.5"},
		{"claude-3-5-sonnet-20241022", "sonnet", "3.5"},
		{"Claude Sonnet 4.5", "sonnet", "4.5"},
		{"Elevated errors on Claude Sonnet 5", "sonnet", "5"},
		{"opus", "opus", ""},
		{"gpt-5.4", "", ""},
		{"", "", ""},
		{nil, "", ""},
	}
	for _, tc := range cases {
		fam, ver := ParseModelString(tc.val)
		if fam != tc.wantFam || ver != tc.wantVer {
			t.Errorf("ParseModelString(%#v) = (%q, %q), want (%q, %q)", tc.val, fam, ver, tc.wantFam, tc.wantVer)
		}
	}
}

func TestIncidentBlocks(t *testing.T) {
	for _, fam := range []string{"", "opus", "sonnet", "haiku"} {
		if !IncidentBlocks("Elevated errors on the Claude API", fam, "") {
			t.Errorf("expected Claude API to block family %q", fam)
		}
		if !IncidentBlocks("Claude Code services issue", fam, "") {
			t.Errorf("expected Claude Code to block family %q", fam)
		}
		if !IncidentBlocks("Anthropic API outage affecting all models", fam, "") {
			t.Errorf("expected Anthropic API to block family %q", fam)
		}
	}

	if !IncidentBlocks("Claude Opus 4.7 elevated", "opus", "") {
		t.Error("expected Opus incident to block opus")
	}
	if !IncidentBlocks("Sonnet 4.6 degraded", "sonnet", "") {
		t.Error("expected Sonnet incident to block sonnet")
	}
	if IncidentBlocks("Claude Opus 4.7 elevated", "sonnet", "") {
		t.Error("Opus incident must not block sonnet")
	}
	if IncidentBlocks("Sonnet 4.6 degraded", "opus", "") {
		t.Error("Sonnet incident must not block opus")
	}

	mf := incMythosFable["name"].(string)
	for _, fam := range []string{"opus", "sonnet", "haiku", ""} {
		if IncidentBlocks(mf, fam, "") {
			t.Errorf("Mythos/Fable incident must not block %q", fam)
		}
	}

	for _, name := range []string{"Claude Opus 4.7 elevated", "Sonnet 4.6 degraded", "Haiku 4.5 elevated"} {
		if !IncidentBlocks(name, "", "") {
			t.Errorf("unknown model must conservatively block on %q", name)
		}
	}

	name5 := "Elevated errors on Claude Sonnet 5"
	if IncidentBlocks(name5, "sonnet", "4.6") {
		t.Error("Sonnet 5 must not block sonnet 4.6")
	}
	if !IncidentBlocks(name5, "sonnet", "5") {
		t.Error("Sonnet 5 must block sonnet 5")
	}
	if !IncidentBlocks(name5, "sonnet", "") {
		t.Error("Sonnet 5 must block versionless sonnet")
	}
	if !IncidentBlocks("Sonnet 4.6 degraded", "sonnet", "4.6") {
		t.Error("Sonnet 4.6 must block sonnet 4.6")
	}
	if !IncidentBlocks("Claude Sonnet 4 degraded", "sonnet", "4.6") {
		t.Error("Sonnet 4 prefix must block sonnet 4.6")
	}
	if IncidentBlocks("Elevated errors on Claude Opus 4.7", "opus", "4.8") {
		t.Error("Opus 4.7 must not block opus 4.8")
	}
	if !IncidentBlocks("Elevated errors on Claude Opus 4.7", "opus", "4.7") {
		t.Error("Opus 4.7 must block opus 4.7")
	}

	multi := "Elevated errors on Claude Opus 4.1 and Claude Sonnet 5"
	if !IncidentBlocks(multi, "sonnet", "5") {
		t.Error("multi-family must block sonnet 5")
	}
	if IncidentBlocks(multi, "sonnet", "4.6") {
		t.Error("multi-family must not block sonnet 4.6")
	}
	if !IncidentBlocks(multi, "opus", "4.1") {
		t.Error("multi-family must block opus 4.1")
	}
	if IncidentBlocks(multi, "opus", "4.8") {
		t.Error("multi-family must not block opus 4.8")
	}

	if !IncidentBlocks("Elevated errors on Claude Fable 5", "fable", "5") {
		t.Error("Fable 5 must block fable 5")
	}
	if !IncidentBlocks(mf, "fable", "5") {
		t.Error("Mythos/Fable 5 must block fable 5")
	}

	for _, fam := range []string{"", "opus", "sonnet"} {
		if IncidentBlocks("Web dashboard slow loading", fam, "") {
			t.Errorf("unrelated incident blocked %q", fam)
		}
		if IncidentBlocks("Stripe billing issue", fam, "") {
			t.Errorf("billing incident blocked %q", fam)
		}
	}
}

func TestBlockingIncidents(t *testing.T) {
	list := []any{incOpus, incSonnet, incMythosFable, incUnrelated}
	opus := BlockingIncidents(list, "opus", "")
	if len(opus) != 1 || opus[0]["name"] != incOpus["name"] {
		t.Fatalf("opus blocking = %#v", opus)
	}
	sonnet := BlockingIncidents(list, "sonnet", "")
	if len(sonnet) != 1 || sonnet[0]["name"] != incSonnet["name"] {
		t.Fatalf("sonnet blocking = %#v", sonnet)
	}

	ccList := []any{incOpus, incSonnet, incHaiku, incMythosFable, incUnrelated}
	unknown := BlockingIncidents(ccList, "", "")
	if len(unknown) != 3 {
		t.Fatalf("unknown model blocking len = %d, want 3", len(unknown))
	}

	malformed := []any{
		map[string]any{},
		map[string]any{"name": nil},
		map[string]any{"name": 42},
		"not a dict",
		nil,
		incOpus,
	}
	got := BlockingIncidents(malformed, "", "")
	if len(got) != 1 || !strings.Contains(got[0]["name"].(string), "Opus") {
		t.Fatalf("malformed blocking = %#v", got)
	}

	if len(BlockingIncidents(nil, "opus", "")) != 0 {
		t.Fatal("nil incidents must return empty")
	}
	if len(BlockingIncidents([]any{}, "opus", "")) != 0 {
		t.Fatal("empty incidents must return empty")
	}
}

func TestModelPersistenceAndPriority(t *testing.T) {
	te, _ := newTestEnv(t, []any{})

	if fam, ver := te.cfg.ReadPersistedModel(); fam != "" || ver != "" {
		t.Fatalf("expected empty persisted model, got (%q, %q)", fam, ver)
	}
	if fam, _ := te.cfg.CurrentModel(""); fam != "" {
		t.Fatalf("expected unknown current model, got %q", fam)
	}

	te.envVars["ANTHROPIC_MODEL"] = "claude-sonnet-4-6"
	if fam, ver := te.cfg.CurrentModel(""); fam != "sonnet" || ver != "4.6" {
		t.Fatalf("env fallback got (%q, %q), want (sonnet, 4.6)", fam, ver)
	}

	if got := te.cfg.PersistModelFamily("claude-opus-4-8", ""); got != "opus" {
		t.Fatalf("PersistModelFamily got %q, want opus", got)
	}
	if fam, ver := te.cfg.CurrentModel(""); fam != "opus" || ver != "4.8" {
		t.Fatalf("persisted priority got (%q, %q), want (opus, 4.8)", fam, ver)
	}

	rawBytes, err := os.ReadFile(te.cfg.ModelStatePath())
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(rawBytes, &state); err != nil {
		t.Fatal(err)
	}
	if state["raw"] != "claude-opus-4-8" || state["source"] != "session_start" {
		t.Fatalf("unexpected state JSON: %#v", state)
	}

	// Unknown model clears persisted family.
	if got := te.cfg.PersistModelFamily("gpt-5.4", ""); got != "" {
		t.Fatalf("expected empty family for gpt-5.4, got %q", got)
	}
	if fam, ver := te.cfg.ReadPersistedModel(); fam != "" || ver != "" {
		t.Fatalf("expected cleared family, got (%q, %q)", fam, ver)
	}

	// Transcript fallback on PersistModelFamily when model is absent.
	transcript := writeTranscript(t, filepath.Join(te.tmpDir, "t.jsonl"), []string{"claude-fable-5"})
	if got := te.cfg.PersistModelFamily(nil, transcript); got != "fable" {
		t.Fatalf("transcript persist got %q, want fable", got)
	}
	if fam, ver := te.cfg.ReadPersistedModel(); fam != "fable" || ver != "5" {
		t.Fatalf("read persisted got (%q, %q), want (fable, 5)", fam, ver)
	}
}

func TestSessionStart(t *testing.T) {
	te, _ := newTestEnv(t, []any{incOpus})

	// Matching model incident injects warning.
	out := te.cfg.HandleSessionStart(map[string]any{"model": "claude-opus-4-7"})
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatal(err)
	}
	hso := parsed["hookSpecificOutput"].(map[string]any)
	if hso["hookEventName"] != "SessionStart" {
		t.Fatalf("hookEventName = %v", hso["hookEventName"])
	}
	ctx := hso["additionalContext"].(string)
	if !strings.Contains(ctx, "Opus 4.7") || !strings.Contains(ctx, "status.claude.com") || !strings.Contains(ctx, "opus 4.7") {
		t.Fatalf("warning missing expected text:\n%s", ctx)
	}

	// Other model incident does not warn.
	if got := te.cfg.HandleSessionStart(map[string]any{"model": "claude-sonnet-4-6"}); got != AllowJSON {
		t.Fatalf("expected allow for sonnet on opus incident, got %s", got)
	}

	// Platform incident warns any model.
	tePlat, _ := newTestEnv(t, []any{incPlatform})
	outPlat := tePlat.cfg.HandleSessionStart(map[string]any{"model": "claude-sonnet-4-6"})
	if outPlat == AllowJSON {
		t.Fatal("expected platform incident warning")
	}

	// Mythos/Fable does not warn for Opus.
	teMF, _ := newTestEnv(t, []any{incMythosFable})
	if got := teMF.cfg.HandleSessionStart(map[string]any{"model": "claude-opus-4-8"}); got != AllowJSON {
		t.Fatalf("expected allow on Mythos/Fable for opus, got %s", got)
	}

	// Disable env vars short-circuit warning while still persisting model.
	for _, envKey := range []string{"INCIDENT_GUARD_DISABLE", "BRAIN_HEALTH_DISABLE_GUARD"} {
		teDis, _ := newTestEnv(t, []any{incOpus})
		teDis.envVars[envKey] = "1"
		if got := teDis.cfg.HandleSessionStart(map[string]any{"model": "claude-opus-4-7"}); got != AllowJSON {
			t.Fatalf("%s=1 did not short-circuit: %s", envKey, got)
		}
		if fam, _ := teDis.cfg.ReadPersistedModel(); fam != "opus" {
			t.Fatalf("%s=1 did not persist model family: got %q", envKey, fam)
		}
	}

	// Fetch failure fails open.
	teFail, _ := newTestEnv(t, nil)
	if got := teFail.cfg.HandleSessionStart(map[string]any{"model": "claude-opus-4-7"}); got != AllowJSON {
		t.Fatalf("fetch failure must allow, got %s", got)
	}

	// Empty/nil payload with no incidents allows.
	teEmpty, _ := newTestEnv(t, []any{})
	if got := teEmpty.cfg.HandleSessionStart(nil); got != AllowJSON {
		t.Fatalf("nil payload must allow, got %s", got)
	}
}

func TestPreToolUse(t *testing.T) {
	// Safe command must not hit network.
	teSafe, calls := newTestEnv(t, []any{incOpus})
	if got := teSafe.cfg.HandlePreToolUse(preToolUsePayload("git status")); got != AllowJSON {
		t.Fatalf("safe command denied: %s", got)
	}
	if atomic.LoadInt32(calls) != 0 {
		t.Fatalf("safe command made %d network calls, want 0", atomic.LoadInt32(calls))
	}

	// Non-Bash tool allows without network call.
	if got := teSafe.cfg.HandlePreToolUse(map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Edit",
		"tool_input":      map[string]any{"file_path": "/tmp/x.go"},
	}); got != AllowJSON {
		t.Fatalf("Edit tool denied: %s", got)
	}
	if atomic.LoadInt32(calls) != 0 {
		t.Fatalf("Edit tool made %d network calls", atomic.LoadInt32(calls))
	}

	// Malformed tool_input and missing command allow.
	if got := teSafe.cfg.HandlePreToolUse(map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input":      "not a dict",
	}); got != AllowJSON {
		t.Fatalf("malformed tool_input denied: %s", got)
	}
	if got := teSafe.cfg.HandlePreToolUse(map[string]any{
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input":      map[string]any{},
	}); got != AllowJSON {
		t.Fatalf("missing command denied: %s", got)
	}

	// Risky command + matching in-use incident denies with full details.
	teDeny, _ := newTestEnv(t, []any{incOpus})
	teDeny.cfg.PersistModelFamily("claude-opus-4-7", "")
	out := teDeny.cfg.HandlePreToolUse(preToolUsePayload("git push origin main"))
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatal(err)
	}
	hso := parsed["hookSpecificOutput"].(map[string]any)
	if hso["permissionDecision"] != "deny" {
		t.Fatalf("permissionDecision = %v", hso["permissionDecision"])
	}
	reason := hso["permissionDecisionReason"].(string)
	for _, needle := range []string{"Opus 4.7", "git push", "https://stspg.io/abc", "INCIDENT_GUARD_DISABLE=1"} {
		if !strings.Contains(reason, needle) {
			t.Errorf("deny reason missing %q:\n%s", needle, reason)
		}
	}

	// Permalink fallback in formatIncident when shortlink is absent.
	incPermalink := map[string]any{
		"name":   "Claude Opus 4.7 outage",
		"impact": "major",
		"incident_updates": []any{
			map[string]any{"permalink_url": "https://status.claude.com/incidents/xyz"},
		},
	}
	tePerm, _ := newTestEnv(t, []any{incPermalink})
	tePerm.cfg.PersistModelFamily("claude-opus-4-7", "")
	outPerm := tePerm.cfg.HandlePreToolUse(preToolUsePayload("git push"))
	if !strings.Contains(outPerm, "https://status.claude.com/incidents/xyz") {
		t.Fatalf("missing permalink_url fallback: %s", outPerm)
	}

	// Other model incident allows.
	teOther, _ := newTestEnv(t, []any{incOpus})
	teOther.cfg.PersistModelFamily("claude-sonnet-4-6", "")
	if got := teOther.cfg.HandlePreToolUse(preToolUsePayload("git push origin main")); got != AllowJSON {
		t.Fatalf("expected allow for sonnet on opus incident, got %s", got)
	}

	// Version mismatch within same family allows.
	teVer, _ := newTestEnv(t, []any{incSonnet5})
	teVer.cfg.PersistModelFamily("claude-sonnet-4-6", "")
	if got := teVer.cfg.HandlePreToolUse(preToolUsePayload("git push origin main")); got != AllowJSON {
		t.Fatalf("expected allow for sonnet 4.6 on Sonnet 5 incident, got %s", got)
	}

	// Unknown model + CC incident denies; Unknown model + Mythos/Fable allows.
	teUnkCC, _ := newTestEnv(t, []any{incOpus})
	if got := teUnkCC.cfg.HandlePreToolUse(preToolUsePayload("git push origin main")); got == AllowJSON {
		t.Fatal("unknown model must deny on CC incident")
	}
	teUnkMF, _ := newTestEnv(t, []any{incMythosFable})
	if got := teUnkMF.cfg.HandlePreToolUse(preToolUsePayload("git push origin main")); got != AllowJSON {
		t.Fatalf("unknown model must allow on Mythos/Fable, got %s", got)
	}

	// Platform incident denies any model.
	tePlat, _ := newTestEnv(t, []any{incClaudeCode})
	tePlat.cfg.PersistModelFamily("claude-sonnet-4-6", "")
	if got := tePlat.cfg.HandlePreToolUse(preToolUsePayload("git push origin main")); got == AllowJSON {
		t.Fatal("platform incident must deny")
	}

	// Disable env var short-circuits PreToolUse.
	teDis, disCalls := newTestEnv(t, []any{incOpus})
	teDis.envVars["INCIDENT_GUARD_DISABLE"] = "true"
	teDis.cfg.PersistModelFamily("claude-opus-4-7", "")
	if got := teDis.cfg.HandlePreToolUse(preToolUsePayload("git push origin main")); got != AllowJSON {
		t.Fatalf("disabled guard denied: %s", got)
	}
	if atomic.LoadInt32(disCalls) != 0 {
		t.Fatalf("disabled guard made %d HTTP calls", atomic.LoadInt32(disCalls))
	}
}

func TestTranscriptModelFallback(t *testing.T) {
	te, _ := newTestEnv(t, []any{incSonnet5})
	te.cfg.HandleSessionStart(map[string]any{
		"source":          "startup",
		"transcript_path": filepath.Join(te.tmpDir, "missing.jsonl"),
	})
	if fam, _ := te.cfg.ReadPersistedModel(); fam != "" {
		t.Fatalf("expected empty persisted model, got %q", fam)
	}

	// Fable 5 session allows on Sonnet 5 incident.
	tFable := writeTranscript(t, filepath.Join(te.tmpDir, "fable.jsonl"), []string{"claude-fable-5"})
	p1 := preToolUsePayload("gh pr merge 142 --squash")
	p1["transcript_path"] = tFable
	if got := te.cfg.HandlePreToolUse(p1); got != AllowJSON {
		t.Fatalf("fable session blocked by Sonnet 5 incident: %s", got)
	}

	// Sonnet 5 session denies on Sonnet 5 incident.
	te2, _ := newTestEnv(t, []any{incSonnet5})
	tSonnet := writeTranscript(t, filepath.Join(te2.tmpDir, "sonnet.jsonl"), []string{"claude-sonnet-5"})
	p2 := preToolUsePayload("gh pr merge 142 --squash")
	p2["transcript_path"] = tSonnet
	out := te2.cfg.HandlePreToolUse(p2)
	if !strings.Contains(out, `"deny"`) || !strings.Contains(out, "Sonnet 5") {
		t.Fatalf("expected Sonnet 5 deny, got %s", out)
	}

	// Newest assistant entry wins; decoy user lines and truncated garbage ignored.
	decoyUser, _ := json.Marshal(map[string]any{
		"type": "user",
		"message": map[string]any{
			"role":    "user",
			"content": `test fixture says "model": "claude-opus-4-8" here`,
		},
	})
	tMixed := writeTranscript(
		t,
		filepath.Join(te.tmpDir, "mixed.jsonl"),
		[]string{"claude-sonnet-4-6", "claude-fable-5"},
		string(decoyUser),
		`{"model" truncated garbage`,
	)
	fam, ver, raw := ModelFromTranscript(tMixed)
	if fam != "fable" || ver != "5" || raw != "claude-fable-5" {
		t.Fatalf("ModelFromTranscript(mixed) = (%q, %q, %q), want (fable, 5, claude-fable-5)", fam, ver, raw)
	}

	// Large >256 KiB transcript seeks tail accurately.
	largePath := filepath.Join(te.tmpDir, "large.jsonl")
	padding := bytes.Repeat([]byte(`{"type":"user","message":{"role":"user","content":"`+strings.Repeat("x", 500)+`"}}`+"\n"), 600)
	tailLine := `{"type":"assistant","message":{"role":"assistant","model":"claude-opus-4-8","content":[]}}` + "\n"
	if err := os.WriteFile(largePath, append(padding, []byte(tailLine)...), 0o644); err != nil {
		t.Fatal(err)
	}
	if fam, ver, _ := ModelFromTranscript(largePath); fam != "opus" || ver != "4.8" {
		t.Fatalf("large transcript tail got (%q, %q), want (opus, 4.8)", fam, ver)
	}

	// Missing and empty transcripts return unknown.
	if fam, ver, raw := ModelFromTranscript(filepath.Join(te.tmpDir, "absent.jsonl")); fam != "" || ver != "" || raw != "" {
		t.Fatalf("absent transcript got (%q, %q, %q)", fam, ver, raw)
	}
	emptyPath := filepath.Join(te.tmpDir, "empty.jsonl")
	if err := os.WriteFile(emptyPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if fam, ver, raw := ModelFromTranscript(emptyPath); fam != "" || ver != "" || raw != "" {
		t.Fatalf("empty transcript got (%q, %q, %q)", fam, ver, raw)
	}
}

func TestMatchRisky(t *testing.T) {
	risky := []struct {
		cmd   string
		label string
	}{
		{"git push origin main", "git push"},
		{"git push", "git push"},
		{"gh pr create --title x", "gh pr create"},
		{"gh pr merge 9 --squash", "gh pr merge"},
		{"gh release create v1.0.0", "gh release create/edit/delete/upload"},
		{"gh release edit v1.0.0 --draft", "gh release create/edit/delete/upload"},
		{"gh release delete v0.1.0 --yes", "gh release create/edit/delete/upload"},
		{"gh release upload v1.0.0 file.tar.gz", "gh release create/edit/delete/upload"},
		{"cd /tmp && git push origin main", "git push"},
		{"bash -c 'git push'", "git push"},
		{"zsh -c \"gh pr merge 1\"", "gh pr merge"},
		{"sh -c 'exec git push'", "git push"},
		{"echo $(git push)", "git push"},
		{"echo `gh pr create`", "gh pr create"},
	}
	for _, tc := range risky {
		if got := MatchRisky(tc.cmd); got != tc.label {
			t.Errorf("MatchRisky(%q) = %q, want %q", tc.cmd, got, tc.label)
		}
	}

	safe := []string{
		"ls -la",
		"git status",
		"git pull",
		"git fetch origin",
		"gh pr view 1",
		"gh pr list --state open",
		"gh pr edit 1 --title x",
		"gh pr review 1 --approve",
		"gh release view v1.0.0",
		"gh release list",
		"gh issue create --title x",
		`echo "reminder: git push later"`,
		`python notify.py --body 'do not git push tonight'`,
	}
	for _, cmd := range safe {
		if got := MatchRisky(cmd); got != "" {
			t.Errorf("MatchRisky(%q) = %q, want empty", cmd, got)
		}
	}
}

func TestCacheHitExpiryCorruptionAndModelRecompute(t *testing.T) {
	te, calls := newTestEnv(t, []any{incOpus})
	te.cfg.PersistModelFamily("claude-opus-4-7", "")

	b1, _ := te.cfg.EvaluatePreToolUseWithCache("")
	b2, _ := te.cfg.EvaluatePreToolUseWithCache("")
	if !b1 || !b2 || atomic.LoadInt32(calls) != 1 {
		t.Fatalf("cache hit failed: b1=%v b2=%v calls=%d", b1, b2, atomic.LoadInt32(calls))
	}

	// Switching persisted model re-evaluates against cached raw list without HTTP call.
	te.cfg.PersistModelFamily("claude-sonnet-4-6", "")
	bSonnet, _ := te.cfg.EvaluatePreToolUseWithCache("")
	if bSonnet || atomic.LoadInt32(calls) != 1 {
		t.Fatalf("per-model recompute failed: bSonnet=%v calls=%d", bSonnet, atomic.LoadInt32(calls))
	}

	// Advance clock past 30s TTL -> triggers refetch.
	te.clock = te.clock.Add(CacheTTL + 5*time.Second)
	_, _ = te.cfg.EvaluatePreToolUseWithCache("")
	if atomic.LoadInt32(calls) != 2 {
		t.Fatalf("TTL expiry did not refetch: calls=%d, want 2", atomic.LoadInt32(calls))
	}

	// Corrupt cache file silently recomputes and writes valid cache JSON.
	if err := os.WriteFile(te.cfg.CachePath(), []byte("not json {{{"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _ = te.cfg.EvaluatePreToolUseWithCache("")
	if atomic.LoadInt32(calls) != 3 {
		t.Fatalf("corrupt cache did not refetch: calls=%d, want 3", atomic.LoadInt32(calls))
	}
	rawCache, err := os.ReadFile(te.cfg.CachePath())
	if err != nil {
		t.Fatal(err)
	}
	var parsedCache map[string]any
	if err := json.Unmarshal(rawCache, &parsedCache); err != nil || parsedCache["cached_at_ns"] == nil {
		t.Fatalf("rewritten cache invalid: %s", string(rawCache))
	}

	// Fetch failure does not write cache file.
	teFail, _ := newTestEnv(t, nil)
	blocked, list := teFail.cfg.EvaluatePreToolUseWithCache("")
	if blocked || len(list) != 0 {
		t.Fatalf("fetch failure must allow: blocked=%v list=%v", blocked, list)
	}
	if _, err := os.Stat(teFail.cfg.CachePath()); !os.IsNotExist(err) {
		t.Fatalf("cache file should not exist on fetch failure, err=%v", err)
	}
}

func TestHTTPFetchFailureModesAndLiveServer(t *testing.T) {
	var mode atomic.Value
	mode.Store("ok")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load().(string) {
		case "ok":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"incidents":[{"name":"Elevated errors on Claude Opus 4.7","impact":"major"}]}`))
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"internal"}`))
		case "bad_json":
			_, _ = w.Write([]byte(`not json {{{`))
		case "array":
			_, _ = w.Write([]byte(`[]`))
		case "slow":
			time.Sleep(150 * time.Millisecond)
			_, _ = w.Write([]byte(`{"incidents":[]}`))
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	cfg := &Config{
		UnresolvedURL: srv.URL,
		HTTPTimeout:   40 * time.Millisecond,
		Getenv: func(k string) string {
			if k == "XDG_CACHE_HOME" {
				return tmp
			}
			return ""
		},
	}
	cfg.PersistModelFamily("claude-opus-4-7", "")

	// Non-2xx, bad JSON, array root, and timeout all fail open and do not write cache.
	for _, m := range []string{"500", "bad_json", "array", "slow"} {
		mode.Store(m)
		out := cfg.HandlePreToolUse(preToolUsePayload("git push origin main"))
		if out != AllowJSON {
			t.Fatalf("mode %q did not fail open: %s", m, out)
		}
		if _, err := os.Stat(cfg.CachePath()); !os.IsNotExist(err) {
			t.Fatalf("mode %q poisoned cache file", m)
		}
	}

	// Valid 200 JSON denies matching model.
	mode.Store("ok")
	out := cfg.HandlePreToolUse(preToolUsePayload("git push origin main"))
	if !strings.Contains(out, `"deny"`) || !strings.Contains(out, "Opus 4.7") {
		t.Fatalf("expected deny on live 200 response, got %s", out)
	}

	// Closed server connection refused fails open.
	srv.Close()
	_ = os.Remove(cfg.CachePath())
	if got := cfg.HandlePreToolUse(preToolUsePayload("git push origin main")); got != AllowJSON {
		t.Fatalf("closed server did not fail open: %s", got)
	}
}
