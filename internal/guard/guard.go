package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	// DefaultStatusURL is Anthropic's public Statuspage summary endpoint.
	DefaultStatusURL = "https://status.claude.com/api/v2/status.json"
	// DefaultUnresolvedURL is Anthropic's public Statuspage unresolved incidents endpoint.
	DefaultUnresolvedURL = "https://status.claude.com/api/v2/incidents/unresolved.json"
	// DefaultHTTPTimeout caps status.claude.com checks so slow responses fail open quickly.
	DefaultHTTPTimeout = 3 * time.Second
	// AllowJSON is the empty object emitted when a hook allows execution.
	AllowJSON = "{}"
)

var disableEnvs = []string{"INCIDENT_GUARD_DISABLE", "BRAIN_HEALTH_DISABLE_GUARD"}

// Config holds runtime dependencies for hook evaluation (all optional; zero values use production defaults).
type Config struct {
	UnresolvedURL string
	HTTPTimeout   time.Duration
	HTTPClient    *http.Client
	FetchJSON     func(url string) (map[string]any, bool)
	Getenv        func(key string) string
	Now           func() time.Time
	Logf          func(msg string)
}

// DefaultConfig returns a production Config wired to status.claude.com, os.Getenv, and time.Now.
func DefaultConfig() *Config {
	return &Config{
		HTTPTimeout: DefaultHTTPTimeout,
	}
}

func (c *Config) unresolvedURL() string {
	if c != nil && c.UnresolvedURL != "" {
		return c.UnresolvedURL
	}
	if override := strings.TrimSpace(c.getenv("INCIDENT_GUARD_UNRESOLVED_URL")); override != "" {
		return override
	}
	return DefaultUnresolvedURL
}

func (c *Config) getenv(key string) string {
	if c != nil && c.Getenv != nil {
		return c.Getenv(key)
	}
	return os.Getenv(key)
}

func (c *Config) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Config) log(msg string) {
	if c != nil && c.Logf != nil {
		c.Logf(fmt.Sprintf("[claude-incident-guard] %s", msg))
	}
}

func (c *Config) guardDisabled() bool {
	for _, name := range disableEnvs {
		switch strings.ToLower(strings.TrimSpace(c.getenv(name))) {
		case "1", "true", "yes", "on":
			return true
		}
	}
	return false
}

func (c *Config) fetchJSON(url string) (map[string]any, bool) {
	if c != nil && c.FetchJSON != nil {
		return c.FetchJSON(url)
	}
	client := (*http.Client)(nil)
	if c != nil {
		client = c.HTTPClient
	}
	if client == nil {
		timeout := DefaultHTTPTimeout
		if c != nil && c.HTTPTimeout > 0 {
			timeout = c.HTTPTimeout
		}
		client = &http.Client{Timeout: timeout}
	}

	resp, err := client.Get(url)
	if err != nil {
		c.log(fmt.Sprintf("fetch %s error: %v; ALLOW (no signal).", url, err))
		return nil, false
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.log(fmt.Sprintf("fetch %s HTTP %d; ALLOW (no signal).", url, resp.StatusCode))
		return nil, false
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		c.log(fmt.Sprintf("fetch %s read error: %v; ALLOW (no signal).", url, err))
		return nil, false
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		c.log(fmt.Sprintf("fetch %s parse error: %v; ALLOW (no signal).", url, err))
		return nil, false
	}
	obj, ok := parsed.(map[string]any)
	if !ok || obj == nil {
		c.log(fmt.Sprintf("fetch %s: response is not a JSON object; ALLOW.", url))
		return nil, false
	}
	return obj, true
}

func (c *Config) cachedOrFetchRawIncidents() ([]any, bool) {
	if inc, ok := c.loadCachedIncidents(); ok {
		return inc, true
	}
	data, ok := c.fetchJSON(c.unresolvedURL())
	if !ok || data == nil {
		return nil, false
	}
	raw, ok := data["incidents"].([]any)
	if !ok || raw == nil {
		raw = []any{}
	}
	c.saveCachedIncidents(raw)
	return raw, true
}

func formatIncident(inc map[string]any) string {
	name, _ := inc["name"].(string)
	if name == "" {
		name = "(unnamed)"
	}
	impact, _ := inc["impact"].(string)
	if impact == "" {
		impact = "?"
	}
	started, _ := inc["started_at"].(string)
	if started == "" {
		started = "?"
	}
	url, _ := inc["shortlink"].(string)
	if url == "" {
		if updates, ok := inc["incident_updates"].([]any); ok && len(updates) > 0 {
			if first, ok := updates[0].(map[string]any); ok && first != nil {
				url, _ = first["permalink_url"].(string)
			}
		}
	}
	if url == "" {
		url = "https://status.claude.com"
	}
	return fmt.Sprintf("  - %s\n    impact=%s started=%s url=%s", name, impact, started, url)
}

func formatIncidents(incidents []map[string]any) string {
	rows := make([]string, 0, len(incidents))
	for _, inc := range incidents {
		rows = append(rows, formatIncident(inc))
	}
	return strings.Join(rows, "\n")
}

func sessionStartWarning(incidents []map[string]any, family, version string) string {
	famTxt := "unknown"
	if family != "" {
		if version != "" {
			famTxt = family + " " + version
		} else {
			famTxt = family
		}
	}
	rows := formatIncidents(incidents)
	return "=== CLAUDE INCIDENT GUARD WARNING ===\n" +
		"\n" +
		"status.claude.com reports an unresolved incident affecting the\n" +
		"model this session uses (in-use model family: " + famTxt + "):\n" +
		rows + "\n" +
		"\n" +
		"Source:  https://status.claude.com\n" +
		"Details: https://status.claude.com/api/v2/incidents/unresolved.json\n" +
		"\n" +
		"What this means:\n" +
		"  - The model this session runs on may be degraded.\n" +
		"  - git push, gh pr create, gh pr merge, gh release create/\n" +
		"    edit/delete/upload will be refused until the incident clears.\n" +
		"\n" +
		"Escape hatch (use sparingly):\n" +
		"  set INCIDENT_GUARD_DISABLE=1 in this shell session.\n" +
		"\n" +
		"=== END CLAUDE INCIDENT GUARD WARNING ==="
}

func denyToolJSON(incidents []map[string]any, riskyLabel string) string {
	rows := formatIncidents(incidents)
	reason := "claude-incident-guard: refusing destructive Bash command because\n" +
		"status.claude.com reports an active incident affecting the model\n" +
		"this session is using.\n" +
		"\n" +
		"Matched: " + riskyLabel + "\n" +
		"\n" +
		"Active incident(s) implicating the in-use model:\n" +
		rows + "\n" +
		"\n" +
		"Options:\n" +
		"  1. Wait for the incident to clear (cache refreshes every 30s\n" +
		"     against status.claude.com).\n" +
		"  2. Run `curl -s https://status.claude.com/api/v2/incidents/unresolved.json`\n" +
		"     for current state.\n" +
		"  3. Set INCIDENT_GUARD_DISABLE=1 to bypass. Use sparingly."

	out := map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       "deny",
			"permissionDecisionReason": reason,
		},
	}
	b, err := json.Marshal(out)
	if err != nil {
		return AllowJSON
	}
	return string(b)
}

// HandleSessionStart processes a Claude Code SessionStart hook payload.
func (c *Config) HandleSessionStart(payload map[string]any) string {
	var modelVal any
	var transcriptPath string
	if payload != nil {
		modelVal = payload["model"]
		transcriptPath, _ = payload["transcript_path"].(string)
	}
	family := c.PersistModelFamily(modelVal, transcriptPath)
	_, version := c.ReadPersistedModel()

	if c.guardDisabled() {
		return AllowJSON
	}
	data, ok := c.fetchJSON(c.unresolvedURL())
	if !ok || data == nil {
		return AllowJSON
	}
	rawInc, _ := data["incidents"].([]any)
	blocking := BlockingIncidents(rawInc, family, version)
	if len(blocking) == 0 {
		return AllowJSON
	}
	out := map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":     "SessionStart",
			"additionalContext": sessionStartWarning(blocking, family, version),
		},
	}
	b, err := json.Marshal(out)
	if err != nil {
		return AllowJSON
	}
	return string(b)
}

// EvaluatePreToolUseWithCache resolves raw unresolved incidents via the 30s
// cache and filters them against the session's current model.
func (c *Config) EvaluatePreToolUseWithCache(transcriptPath string) (bool, []map[string]any) {
	raw, ok := c.cachedOrFetchRawIncidents()
	if !ok {
		return false, nil
	}
	family, version := c.CurrentModel(transcriptPath)
	blocking := BlockingIncidents(raw, family, version)
	return len(blocking) > 0, blocking
}

// HandlePreToolUse processes a Claude Code PreToolUse hook payload.
func (c *Config) HandlePreToolUse(payload map[string]any) string {
	if c.guardDisabled() {
		return AllowJSON
	}
	if payload == nil {
		return AllowJSON
	}
	toolName, _ := payload["tool_name"].(string)
	if toolName != "Bash" {
		return AllowJSON
	}
	toolInput, ok := payload["tool_input"].(map[string]any)
	if !ok || toolInput == nil {
		return AllowJSON
	}
	command, ok := toolInput["command"].(string)
	if !ok {
		return AllowJSON
	}
	riskyLabel := MatchRisky(command)
	if riskyLabel == "" {
		return AllowJSON
	}
	transcriptPath, _ := payload["transcript_path"].(string)
	blocked, incidents := c.EvaluatePreToolUseWithCache(transcriptPath)
	if !blocked {
		return AllowJSON
	}
	c.log(fmt.Sprintf(
		"PreToolUse: DENY Bash matching %q (%d incident(s) implicating the in-use model)",
		riskyLabel, len(incidents),
	))
	return denyToolJSON(incidents, riskyLabel)
}

// Decide dispatches a parsed Claude Code hook JSON object by hook_event_name.
func (c *Config) Decide(payload map[string]any) string {
	if payload == nil {
		return AllowJSON
	}
	event, _ := payload["hook_event_name"].(string)
	switch event {
	case "SessionStart":
		return c.HandleSessionStart(payload)
	case "PreToolUse":
		return c.HandlePreToolUse(payload)
	default:
		return AllowJSON
	}
}

// Run reads a Claude Code hook payload from stdin and writes the JSON response
// to stdout, failing open to "{}" on empty, malformed, or non-object input.
func Run(stdin io.Reader, stdout, stderr io.Writer, cfg *Config) int {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	if cfg.Logf == nil && stderr != nil {
		cfgCopy := *cfg
		cfgCopy.Logf = func(msg string) {
			fmt.Fprintln(stderr, msg)
		}
		cfg = &cfgCopy
	}

	raw, err := io.ReadAll(stdin)
	if err != nil || len(raw) == 0 {
		fmt.Fprintln(stdout, AllowJSON)
		return 0
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		cfg.log(fmt.Sprintf("invalid JSON on stdin (%v); ALLOW.", err))
		fmt.Fprintln(stdout, AllowJSON)
		return 0
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		cfg.log("invalid JSON on stdin (trailing data); ALLOW.")
		fmt.Fprintln(stdout, AllowJSON)
		return 0
	}

	obj, ok := parsed.(map[string]any)
	if !ok || obj == nil {
		cfg.log(fmt.Sprintf("stdin parsed to %T; ALLOW.", parsed))
		fmt.Fprintln(stdout, AllowJSON)
		return 0
	}
	fmt.Fprintln(stdout, cfg.Decide(obj))
	return 0
}
