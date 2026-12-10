# AGENTS.md - claude-incident-guard
<!-- Public repository: keep all documentation and examples strictly public-safe (no private hosts, IPs, tokens, or internal org details). -->

## Purpose
Claude Code hook that blocks destructive operations when Anthropic reports an active incident affecting the current session's model.

## Engineering rules
- **Verify before claiming:** check repo files, tests, and live docs before asserting API behavior, hook contracts, or CLI flags. Mark anything unverified as `UNVERIFIED`.
- **Read before editing:** read the target file(s) and `README.md` before making changes.
- **Safety & public hygiene:** never commit secrets, API keys, PII, or private infrastructure details.
- **No stubs:** ship complete implementations with real tests that assert concrete hook inputs/outputs and exit codes (no mock-only theater assertions).
- **Minimal diff:** one focused change per PR on a topic branch off `main`. Never push directly to `main`.
- **Keep hooks fast and fail-safe:** preserve timeout and error-handling contracts documented in `README.md`.

## Antigravity / Google agent surfaces
- Antigravity (`This Computer` and Remote Agents) auto-loads `<repo>/AGENTS.md` (plain Markdown, no YAML frontmatter, <=24 KB).
- Keep any environment setup in `.agents/environment.json` free of secrets.

## Style
- Direct, technical, concise output naming exact files, line numbers, commands, and observed test results.
- Use ASCII hyphens `-` (no em dashes).
