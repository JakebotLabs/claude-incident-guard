package guard

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// CacheTTL is the PreToolUse cache lifetime for raw unresolved incidents.
	CacheTTL = 30 * time.Second

	transcriptTailBytes = 256 * 1024
)

type modelStateFile struct {
	Family  *string `json:"family"`
	Version *string `json:"version"`
	Raw     string  `json:"raw"`
	Source  string  `json:"source"`
	AtNs    int64   `json:"at_ns"`
}

type decisionCacheFile struct {
	Incidents  []any  `json:"incidents"`
	CachedAtNs *int64 `json:"cached_at_ns"`
}

func (c *Config) cacheBaseDir() string {
	if xdg := c.getenv("XDG_CACHE_HOME"); xdg != "" {
		return xdg
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache")
	}
	return filepath.Join(os.TempDir(), ".cache")
}

// ModelStatePath returns the path to session_model.json under XDG_CACHE_HOME.
func (c *Config) ModelStatePath() string {
	return filepath.Join(c.cacheBaseDir(), "claude-incident-guard", "session_model.json")
}

// CachePath returns the path to decision.json under XDG_CACHE_HOME.
func (c *Config) CachePath() string {
	return filepath.Join(c.cacheBaseDir(), "claude-incident-guard", "decision.json")
}

func writeJSONAtomic(path string, v any) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
	}
}

func strPtrOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (c *Config) writeModelState(family, version, raw, source string) {
	writeJSONAtomic(c.ModelStatePath(), modelStateFile{
		Family:  strPtrOrNil(family),
		Version: strPtrOrNil(version),
		Raw:     raw,
		Source:  source,
		AtNs:    c.now().UnixNano(),
	})
}

// PersistModelFamily captures the session's active model (falling back to the
// session transcript JSONL when SessionStart omits "model") and writes
// session_model.json.
func (c *Config) PersistModelFamily(modelValue any, transcriptPath string) string {
	s := ModelToString(modelValue)
	family, version := ParseModelString(s)
	raw, source := s, "session_start"
	if family == "" && transcriptPath != "" {
		tFam, tVer, tRaw := ModelFromTranscript(transcriptPath)
		if tFam != "" {
			family, version, raw, source = tFam, tVer, tRaw, "transcript"
		}
	}
	c.writeModelState(family, version, raw, source)
	return family
}

// ReadPersistedModel reads (family, version) from session_model.json.
func (c *Config) ReadPersistedModel() (string, string) {
	raw, err := os.ReadFile(c.ModelStatePath())
	if err != nil {
		return "", ""
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed == nil {
		return "", ""
	}
	fam, _ := parsed["family"].(string)
	ver, _ := parsed["version"].(string)
	if fam == "" {
		return "", ""
	}
	return fam, ver
}

// ModelFromTranscript resolves (family, version, modelID) from the newest
// assistant entry in the last 256 KiB of a Claude Code session transcript JSONL.
func ModelFromTranscript(transcriptPath string) (string, string, string) {
	if transcriptPath == "" {
		return "", "", ""
	}
	f, err := os.Open(transcriptPath)
	if err != nil {
		return "", "", ""
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return "", "", ""
	}
	offset := info.Size() - transcriptTailBytes
	if offset < 0 {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", "", ""
	}
	tailBytes, err := io.ReadAll(f)
	if err != nil {
		return "", "", ""
	}

	lines := strings.Split(string(tailBytes), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimRight(lines[i], "\r")
		if !strings.Contains(line, `"model"`) {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil || entry == nil {
			continue
		}
		if entry["type"] != "assistant" {
			continue
		}
		msg, ok := entry["message"].(map[string]any)
		if !ok || msg == nil {
			continue
		}
		modelID := msg["model"]
		fam, ver := ParseModelString(modelID)
		if fam != "" {
			return fam, ver, anyStringOrEmpty(modelID)
		}
	}
	return "", "", ""
}

// CurrentModel returns the active session's (family, version), preferring
// transcript > persisted SessionStart state > ANTHROPIC_MODEL env var.
func (c *Config) CurrentModel(transcriptPath string) (string, string) {
	if transcriptPath != "" {
		fam, ver, raw := ModelFromTranscript(transcriptPath)
		if fam != "" {
			if persistedFam, _ := c.ReadPersistedModel(); persistedFam == "" {
				c.writeModelState(fam, ver, raw, "transcript")
			}
			return fam, ver
		}
	}
	if fam, ver := c.ReadPersistedModel(); fam != "" {
		return fam, ver
	}
	return ParseModelString(c.getenv("ANTHROPIC_MODEL"))
}

func (c *Config) loadCachedIncidents() ([]any, bool) {
	raw, err := os.ReadFile(c.CachePath())
	if err != nil {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, false
	}
	num, ok := obj["cached_at_ns"].(json.Number)
	if !ok {
		return nil, false
	}
	cachedAtNs, err := num.Int64()
	if err != nil {
		return nil, false
	}
	if c.now().UnixNano()-cachedAtNs >= int64(CacheTTL) {
		return nil, false
	}
	inc, ok := obj["incidents"].([]any)
	if !ok {
		return nil, false
	}
	return inc, true
}

func (c *Config) saveCachedIncidents(incidents []any) {
	nowNs := c.now().UnixNano()
	if incidents == nil {
		incidents = []any{}
	}
	writeJSONAtomic(c.CachePath(), decisionCacheFile{
		Incidents:  incidents,
		CachedAtNs: &nowNs,
	})
}
