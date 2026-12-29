// Command claude-incident-guard is a zero-dependency Claude Code hook binary
// that blocks destructive Bash commands when status.claude.com reports an
// unresolved incident affecting the session's active model.
package main

import (
	"os"

	"github.com/JakebotLabs/claude-incident-guard/internal/guard"
)

func main() {
	os.Exit(guard.Run(os.Stdin, os.Stdout, os.Stderr, guard.DefaultConfig()))
}
