// Package guard implements the Claude Code SessionStart and PreToolUse hook
// logic that blocks destructive Bash commands when status.claude.com reports
// an unresolved incident affecting the session's active model.
package guard

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	ccModelFamilies  = []string{"opus", "sonnet", "haiku"}
	allModelFamilies = []string{"opus", "sonnet", "haiku", "fable", "mythos"}

	familyWordREs    map[string]*regexp.Regexp
	familyAfterVREs  map[string]*regexp.Regexp
	familyBeforeVREs map[string]*regexp.Regexp

	ccFamilyRE = regexp.MustCompile(`(?i)\b(?:opus|sonnet|haiku)\b`)
	platformRE = regexp.MustCompile(`(?i)\b(?:claude\s+code|claude\s+api|anthropic\s+api|all\s+models|every\s+model)\b`)
	verSplitRE = regexp.MustCompile(`[-._]`)
)

const versionRunPattern = `(\d+(?:[-._]\d+)*)`

func init() {
	familyWordREs = make(map[string]*regexp.Regexp, len(allModelFamilies))
	familyAfterVREs = make(map[string]*regexp.Regexp, len(allModelFamilies))
	familyBeforeVREs = make(map[string]*regexp.Regexp, len(allModelFamilies))
	for _, fam := range allModelFamilies {
		q := regexp.QuoteMeta(fam)
		familyWordREs[fam] = regexp.MustCompile(`(?i)\b` + q + `\b`)
		familyAfterVREs[fam] = regexp.MustCompile(`(?i)` + q + `[-_.\s]+v?` + versionRunPattern)
		familyBeforeVREs[fam] = regexp.MustCompile(`(?i)` + versionRunPattern + `[-_.\s]+` + q)
	}
}

// ModelToString extracts a model identifier string from SessionStart's "model"
// field, which may be either a bare string or a JSON object.
func ModelToString(modelValue any) string {
	switch v := modelValue.(type) {
	case string:
		return v
	case map[string]any:
		for _, key := range []string{"id", "model", "name", "display_name"} {
			if s, ok := v[key].(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

// FamilyFromModelString returns the recognized model family slug
// (opus/sonnet/haiku/fable/mythos), or "" if none is present.
func FamilyFromModelString(value any) string {
	fam, _ := ParseModelString(value)
	return fam
}

// ParseModelString splits a model id or display name into (family, version).
// Version is dot-normalized ("4.6", "5") or "" when absent.
func ParseModelString(value any) (string, string) {
	if value == nil {
		return "", ""
	}
	var s string
	switch v := value.(type) {
	case string:
		if v == "" {
			return "", ""
		}
		s = strings.ToLower(v)
	case bool:
		if !v {
			return "", ""
		}
		s = strings.ToLower(fmt.Sprint(v))
	default:
		s = strings.ToLower(fmt.Sprint(v))
		if s == "" || s == "0" {
			return "", ""
		}
	}

	for _, fam := range allModelFamilies {
		if strings.Contains(s, fam) {
			return fam, versionForFamily(s, fam)
		}
	}
	return "", ""
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func normalizeVersion(run string) string {
	parts := verSplitRE.Split(run, -1)
	kept := make([]string, 0, len(parts))
	for _, c := range parts {
		// Components longer than 3 digits are date stamps (e.g. 20251001), not version parts.
		if isDigits(c) && len(c) <= 3 {
			kept = append(kept, c)
		}
	}
	return strings.Join(kept, ".")
}

func versionForFamily(textLower, family string) string {
	afterRE, ok := familyAfterVREs[family]
	if !ok {
		q := regexp.QuoteMeta(family)
		afterRE = regexp.MustCompile(`(?i)` + q + `[-_.\s]+v?` + versionRunPattern)
	}
	if m := afterRE.FindStringSubmatch(textLower); len(m) > 1 {
		if ver := normalizeVersion(m[1]); ver != "" {
			return ver
		}
	}

	beforeRE, ok := familyBeforeVREs[family]
	if !ok {
		q := regexp.QuoteMeta(family)
		beforeRE = regexp.MustCompile(`(?i)` + versionRunPattern + `[-_.\s]+` + q)
	}
	if m := beforeRE.FindStringSubmatch(textLower); len(m) > 1 {
		return normalizeVersion(m[1])
	}
	return ""
}

func versionsCompatible(a, b string) bool {
	if a == "" || b == "" {
		return true
	}
	ap := strings.Split(a, ".")
	bp := strings.Split(b, ".")
	n := len(ap)
	if len(bp) < n {
		n = len(bp)
	}
	for i := 0; i < n; i++ {
		if ap[i] != bp[i] {
			return false
		}
	}
	return true
}

// IncidentBlocks returns true when an incident with the given name should gate
// destructive work for a session using inUseFamily / inUseVersion.
func IncidentBlocks(name, inUseFamily, inUseVersion string) bool {
	if platformRE.MatchString(name) {
		return true
	}
	if inUseFamily != "" {
		famLower := strings.ToLower(inUseFamily)
		famRE, ok := familyWordREs[famLower]
		if !ok {
			famRE = regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(famLower) + `\b`)
		}
		if !famRE.MatchString(name) {
			return false
		}
		if inUseVersion != "" {
			incVer := versionForFamily(strings.ToLower(name), famLower)
			if incVer != "" && !versionsCompatible(inUseVersion, incVer) {
				return false
			}
		}
		return true
	}
	return ccFamilyRE.MatchString(name)
}

// BlockingIncidents filters raw incident items down to JSON object entries
// whose "name" implicates the active model.
func BlockingIncidents(incidents []any, inUseFamily, inUseVersion string) []map[string]any {
	var out []map[string]any
	for _, item := range incidents {
		inc, ok := item.(map[string]any)
		if !ok || inc == nil {
			continue
		}
		name := anyStringOrEmpty(inc["name"])
		if IncidentBlocks(name, inUseFamily, inUseVersion) {
			out = append(out, inc)
		}
	}
	return out
}

func anyStringOrEmpty(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if !x {
			return ""
		}
		return "True"
	default:
		s := fmt.Sprint(x)
		if s == "0" {
			return ""
		}
		return s
	}
}
