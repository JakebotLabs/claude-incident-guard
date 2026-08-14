# claude-incident-guard

A Claude Code hook that blocks destructive operations when Anthropic reports an active incident affecting your session's model.

**The problem:** Claude Code's new Auto mode lets the model act without permission prompts. If an Anthropic incident degrades reasoning, there's nothing to slow it down before it pushes bad code, creates a broken PR, or merges something wrong.

**The solution:** Two hook entries in your Claude Code settings that gate `git push`, `gh pr create`, `gh pr merge`, and `gh release` commands against [status.claude.com](https://status.claude.com) — and only block when the incident actually implicates the model your session is running.

## Features

- **Model-aware gating.** A Sonnet-only incident doesn't block an Opus session. A "Claude Sonnet 5" incident doesn't block a `claude-sonnet-4-6` session. Only incidents that match your actual model (family + version) trigger a block.
- **Permissive on failure.** Network timeout, 5xx, unreachable status page → ALLOW. The hook never breaks your session because status.claude.com is briefly slow.
- **30-second cache.** The unresolved incident list is cached for 30 seconds on the PreToolUse hot path. Fast, no extra network calls per command.
- **Model identity from transcript.** Claude Code's `SessionStart` event has an optional `model` field that sometimes doesn't arrive. The hook reads the model from your session transcript as a fallback.
- **Zero dependencies.** Python 3.8+ standard library only.

## Install

Copy `claude_incident_guard.py` anywhere on disk. Then add two entries to Claude Code's `~/.claude/settings.json`:

```json
{
  "hooks": {
    "SessionStart": [
      {
        "matcher": "startup|resume|clear|compact",
        "hooks": [
          {
            "type": "command",
            "command": "python /path/to/claude_incident_guard.py"
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "python /path/to/claude_incident_guard.py"
          }
        ]
      }
    ]
  }
}
```

Replace `/path/to/claude_incident_guard.py` with the actual path.

## What gets blocked

When an active incident implicates your model:

- `git push`
- `gh pr create`
- `gh pr merge`
- `gh release create`, `edit`, `delete`, `upload`

Read-only and local operations are always allowed.

## Escape hatch

```bash
INCIDENT_GUARD_DISABLE=1 git push origin main
```

Or set it for the session:

```bash
export INCIDENT_GUARD_DISABLE=1
```

## How it works

**SessionStart:** On every new session, the hook captures your model (from the `model` field or the session transcript), persists it for the PreToolUse half, then checks for unresolved incidents. If one implicates your model, it injects a warning into the session context.

**PreToolUse:** Before any Bash command matching the destructive patterns, the hook checks for unresolved incidents (with a 30s cache). If the in-use model is implicated, the command is denied with the incident details and a `curl` command to check current status.

**Model matching:** Platform-wide outage terms (`claude api`, `claude code`, `all models`) block any session. Model-specific incidents (`Elevated errors on Claude Opus 4.7`) only block sessions running that model. Version-aware: `Claude Sonnet 5` does not block a `claude-sonnet-4-6` session.

## Testing

```bash
pip install pytest
pytest tests/ -v
```

All tests run offline — no real HTTP calls.

## Status page

The hook queries:

- `https://status.claude.com/api/v2/incidents/unresolved.json`

Public endpoint, no auth, sub-second response under normal load.
