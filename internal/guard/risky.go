package guard

import "regexp"

const cmdProgramPrefix = `(?:(?:^|[;&|(\n` + "`" + `])|\b(?:ba|z)?sh\s+-c\s+["']?)\s*(?:exec\s+)?`

type riskyRule struct {
	re    *regexp.Regexp
	label string
}

var riskyPatterns = []riskyRule{
	{
		re:    regexp.MustCompile(`(?i)` + cmdProgramPrefix + `git\s+push\b`),
		label: "git push",
	},
	{
		re:    regexp.MustCompile(`(?i)` + cmdProgramPrefix + `gh\s+pr\s+create\b`),
		label: "gh pr create",
	},
	{
		re:    regexp.MustCompile(`(?i)` + cmdProgramPrefix + `gh\s+pr\s+merge\b`),
		label: "gh pr merge",
	},
	{
		re:    regexp.MustCompile(`(?i)` + cmdProgramPrefix + `gh\s+release\s+(?:create|edit|delete|upload)\b`),
		label: "gh release create/edit/delete/upload",
	},
}

// MatchRisky returns the short label of the first destructive Bash command
// pattern matching command at program position, or "" if the command is safe.
func MatchRisky(command string) string {
	for _, rule := range riskyPatterns {
		if rule.re.MatchString(command) {
			return rule.label
		}
	}
	return ""
}
