"""claude-incident-guard: Claude Code hook that blocks destructive operations during Anthropic incidents.

Dispatched by ``hook_event_name`` in Claude Code's hook system. Hits
status.claude.com endpoints to gate sessions when an incident degrades
THE MODEL THIS SESSION ACTUALLY USES.

- ``SessionStart`` (matcher ``startup|resume|clear|compact``): captures
  the session's model, persists its family so the PreToolUse half can be
  model-aware, then checks for unresolved incidents. If any incident
  implicates the in-use model, injects a warning via ``additionalContext``.

- ``PreToolUse`` (matcher ``Bash``): for Bash commands matching destructive
  patterns (``git push``, ``gh pr create``, ``gh pr merge``,
  ``gh release {create,edit,delete,upload}``), checks for unresolved
  incidents and refuses if one implicates the in-use model.

Model-aware gating: the hook discriminates by model family AND version so
a Sonnet-only incident does not block an Opus session, and a "Claude
Sonnet 5" incident does not block a claude-sonnet-4-6 session.

Resolution order for the in-use model:
  session transcript (newest assistant entry)
    > state persisted at SessionStart
    > ANTHROPIC_MODEL env var
    > unknown (conservative: blocks on any core Claude Code family)

Escape hatch: set ``INCIDENT_GUARD_DISABLE=1`` (or the legacy alias
``BRAIN_HEALTH_DISABLE_GUARD=1``) to bypass all checks unconditionally.

Failure modes are intentionally permissive: network timeout, 5xx, parse
error, and unreachable status page all ALLOW. The hook must never break
Claude Code sessions because status.claude.com is briefly slow.

Install
-------
Copy this file anywhere on disk, then wire two entries in Claude Code's
``~/.claude/settings.json`` hooks block::

    {
      "hooks": {
        "SessionStart": [
          {
            "matcher": "startup|resume|clear|compact",
            "hooks": [{"type": "command",
                       "command": "python /path/to/claude_incident_guard.py"}]
          }
        ],
        "PreToolUse": [
          {
            "matcher": "Bash",
            "hooks": [{"type": "command",
                       "command": "python /path/to/claude_incident_guard.py"}]
          }
        ]
      }
    }

Requires Python 3.8+ and nothing beyond the standard library.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


# --- Endpoints + tunables ---------------------------------------------------


STATUS_URL = "https://status.claude.com/api/v2/status.json"
UNRESOLVED_URL = "https://status.claude.com/api/v2/incidents/unresolved.json"

# 3-second connect/read timeout. status.claude.com is fast in practice;
# if it's briefly slow, ALLOW with stderr log rather than adding latency.
HTTP_TIMEOUT_SECONDS = 3

# 30-second cache TTL on the PreToolUse hot path. PreToolUse can fire many
# times in a tight loop (rebase+push, series of gh release commands); the
# cache saves ~200ms per gated call after the first. The cache stores the
# RAW unresolved incident list -- the per-model gating decision is
# recomputed each call so a model switch or another session sharing the
# cache stays correct.
CACHE_TTL_SECONDS = 30
_NS_PER_SECOND = 1_000_000_000


# --- Environment configuration ---------------------------------------------


# Both names disable the guard. INCIDENT_GUARD_DISABLE is the clean public
# name; BRAIN_HEALTH_DISABLE_GUARD is kept for operator muscle memory.
DISABLE_ENVS = ("INCIDENT_GUARD_DISABLE", "BRAIN_HEALTH_DISABLE_GUARD")
_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _env_truthy(name: str) -> bool:
    val = os.environ.get(name, "").strip().lower()
    return val in _TRUTHY


def _guard_disabled() -> bool:
    return any(_env_truthy(e) for e in DISABLE_ENVS)


# --- Risky Bash command patterns -------------------------------------------


# Match only at command-program position: start-of-string, after a shell
# separator, or after a ``bash -c`` / ``sh -c`` opener. Prose inside
# quoted strings (echo "...", --body '...') is at argument position and
# is allowed through.
_CMD_PROGRAM_PREFIX = (
    r'(?:'
    r'(?:^|[;&|(\n`])'
    r'|'
    r'\b(?:ba|z)?sh\s+-c\s+["\']?'
    r')'
    r'\s*(?:exec\s+)?'
)

_RISKY_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(_CMD_PROGRAM_PREFIX + r'git\s+push\b', re.IGNORECASE),
        "git push",
    ),
    (
        re.compile(_CMD_PROGRAM_PREFIX + r'gh\s+pr\s+create\b', re.IGNORECASE),
        "gh pr create",
    ),
    (
        re.compile(_CMD_PROGRAM_PREFIX + r'gh\s+pr\s+merge\b', re.IGNORECASE),
        "gh pr merge",
    ),
    (
        re.compile(
            _CMD_PROGRAM_PREFIX + r'gh\s+release\s+(?:create|edit|delete|upload)\b',
            re.IGNORECASE,
        ),
        "gh release create/edit/delete/upload",
    ),
)


def _match_risky(command: str) -> str | None:
    """Return the short label of the first risky pattern that fires, or
    None if the command is not risky."""
    for pattern, label in _RISKY_PATTERNS:
        if pattern.search(command):
            return label
    return None


# --- Model family detection + incident classification ----------------------


# Families the conservative UNKNOWN-model fallback gates on. Fable and
# Mythos are excluded even though Claude Code sessions can run them: a
# June-2026-style product-availability incident naming those families
# would false-block all work for weeks when matched blindly. Sessions
# actually running fable/mythos are covered by the KNOWN-family path
# (the transcript fallback makes an unknown family rare).
_CC_MODEL_FAMILIES = ("opus", "sonnet", "haiku")

# All model families we know how to recognize in model ids and incident names.
_ALL_MODEL_FAMILIES = ("opus", "sonnet", "haiku", "fable", "mythos")

_FAMILY_RES = {
    fam: re.compile(r'\b' + fam + r'\b', re.IGNORECASE)
    for fam in _ALL_MODEL_FAMILIES
}
_CC_FAMILY_RE = re.compile(
    r'\b(?:' + '|'.join(_CC_MODEL_FAMILIES) + r')\b', re.IGNORECASE
)

# Platform-wide outage terms: an incident matching one of these gates
# regardless of which model the session uses.
_PLATFORM_RE = re.compile(
    r'\b(?:claude\s+code|claude\s+api|anthropic\s+api|all\s+models|every\s+model)\b',
    re.IGNORECASE,
)


def _family_from_model_string(value: Any) -> str | None:
    """Return the model family (opus/sonnet/haiku/fable/mythos) found in a
    model id string like 'claude-opus-4-8', or None if none recognized."""
    return _parse_model_string(value)[0]


def _parse_model_string(value: Any) -> tuple[str | None, str | None]:
    """Split a model identifier into (family, version).

    Handles id form ('claude-fable-5', 'claude-sonnet-4-6') and display
    form ('Claude Sonnet 4.5'). Version is a dot-joined string ('5',
    '4.6') or None when the string carries no recognizable version next
    to the family."""
    if not value:
        return None, None
    s = str(value).lower()
    for fam in _ALL_MODEL_FAMILIES:
        if fam in s:
            return fam, _version_for_family(s, fam)
    return None, None


# A version run: digits optionally continued by more dot/dash/underscore
# separated digits ("5", "4-6", "4.5", "4-5-20251001").
_VERSION_RUN = r'(\d+(?:[-._]\d+)*)'


def _normalize_version(run: str) -> str | None:
    """'4-6' / '4.6' / '4_6' -> '4.6'. Components longer than 3 digits
    are date stamps, not version parts -- drop them."""
    comps = [c for c in re.split(r'[-._]', run) if c.isdigit() and len(c) <= 3]
    return ".".join(comps) if comps else None


def _version_for_family(text_lower: str, family: str) -> str | None:
    """Extract the version adjacent to THIS family in a lowercased model id
    or incident name. Checks after the family slug first, then before it
    for legacy id order ('claude-3-5-sonnet-20241022')."""
    after = re.search(re.escape(family) + r'[-_.\s]+v?' + _VERSION_RUN, text_lower)
    if after:
        version = _normalize_version(after.group(1))
        if version:
            return version
    before = re.search(_VERSION_RUN + r'[-_.\s]+' + re.escape(family), text_lower)
    if before:
        return _normalize_version(before.group(1))
    return None


def _versions_compatible(a: str | None, b: str | None) -> bool:
    """True when two dotted versions could denote the same model line:
    equal, or one a component-prefix of the other ('4' covers '4.6').
    Any missing side is compatible (conservative)."""
    if not a or not b:
        return True
    return all(x == y for x, y in zip(a.split("."), b.split(".")))


def _model_to_string(model_value: Any) -> str:
    """SessionStart's 'model' may be a bare id string or an object. Coerce
    to a string we can scan for a family slug."""
    if isinstance(model_value, str):
        return model_value
    if isinstance(model_value, dict):
        for key in ("id", "model", "name", "display_name"):
            v = model_value.get(key)
            if isinstance(v, str) and v:
                return v
    return ""


def _incident_blocks(
    name: str, in_use_family: str | None, in_use_version: str | None = None
) -> bool:
    """True if this incident should gate destructive work for a session
    running on ``in_use_family`` / ``in_use_version``.

    - Platform-wide outage term -> gate (affects every model).
    - Known in-use family -> gate ONLY if the incident names that family;
      when both the session and the incident carry a version, gate only if
      the versions are compatible -- "Claude Sonnet 5" does not gate a
      claude-sonnet-4-6 session.
    - Unknown in-use family -> conservative: gate if the incident names
      any family from the conservative set (opus/sonnet/haiku).
    """
    n = name or ""
    if _PLATFORM_RE.search(n):
        return True
    if in_use_family:
        fam_re = _FAMILY_RES.get(in_use_family)
        if fam_re is None:
            fam_re = re.compile(r'\b' + re.escape(in_use_family) + r'\b', re.IGNORECASE)
        if not fam_re.search(n):
            return False
        if in_use_version:
            incident_version = _version_for_family(n.lower(), in_use_family)
            if incident_version and not _versions_compatible(
                in_use_version, incident_version
            ):
                return False
        return True
    return bool(_CC_FAMILY_RE.search(n))


def _blocking_incidents(
    incidents: list[Any],
    in_use_family: str | None,
    in_use_version: str | None = None,
) -> list[dict[str, Any]]:
    """Filter to incidents that gate work for the in-use model."""
    out: list[dict[str, Any]] = []
    for i in incidents or []:
        if isinstance(i, dict) and _incident_blocks(
            str(i.get("name") or ""), in_use_family, in_use_version
        ):
            out.append(i)
    return out


# --- Per-session model state (captured at SessionStart) --------------------


def _model_state_path() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".cache"
    return base / "claude-incident-guard" / "session_model.json"


def _write_model_state(
    family: str | None, version: str | None, raw: str, source: str
) -> None:
    p = _model_state_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".json.tmp")
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(
                {
                    "family": family,
                    "version": version,
                    "raw": raw,
                    "source": source,
                    "at_ns": time.time_ns(),
                },
                f,
            )
        os.replace(tmp, p)
    except OSError:
        pass


def _persist_model_family(
    model_value: Any, transcript_path: Any = None
) -> str | None:
    """Best-effort: record the in-use model so the PreToolUse half (whose
    payload has no 'model' field) can be model-aware. Always rewrites so
    the file reflects the CURRENT session."""
    s = _model_to_string(model_value)
    family, version = _parse_model_string(s)
    raw, source = s, "session_start"
    if family is None and isinstance(transcript_path, str) and transcript_path:
        t_family, t_version, t_raw = _model_from_transcript(transcript_path)
        if t_family:
            family, version, raw, source = t_family, t_version, t_raw, "transcript"
    _write_model_state(family, version, raw, source)
    return family


def _read_persisted_model() -> tuple[str | None, str | None]:
    try:
        with _model_state_path().open("r", encoding="utf-8") as f:
            data = json.load(f)
    except (FileNotFoundError, OSError, json.JSONDecodeError):
        return None, None
    if not isinstance(data, dict):
        return None, None
    fam = data.get("family")
    ver = data.get("version")
    fam = fam if isinstance(fam, str) and fam else None
    ver = ver if isinstance(ver, str) and ver else None
    return fam, (ver if fam else None)


def _read_persisted_model_family() -> str | None:
    return _read_persisted_model()[0]


# How much of the transcript tail to scan for the newest assistant entry.
_TRANSCRIPT_TAIL_BYTES = 256 * 1024


def _model_from_transcript(
    transcript_path: Any,
) -> tuple[str | None, str | None, str]:
    """Resolve (family, version, model_id) from the newest assistant entry
    in the session transcript JSONL, or (None, None, '') if unavailable."""
    try:
        p = Path(transcript_path)
        with p.open("rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - _TRANSCRIPT_TAIL_BYTES))
            tail = f.read().decode("utf-8", errors="replace")
    except (OSError, TypeError, ValueError):
        return None, None, ""
    for line in reversed(tail.splitlines()):
        if '"model"' not in line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(entry, dict) or entry.get("type") != "assistant":
            continue
        message = entry.get("message")
        if not isinstance(message, dict):
            continue
        model_id = message.get("model")
        family, version = _parse_model_string(model_id)
        if family:
            return family, version, str(model_id)
    return None, None, ""


def _current_model(transcript_path: Any = None) -> tuple[str | None, str | None]:
    """Best-effort in-use model as (family, version). Priority:
    session transcript > persisted SessionStart state > ANTHROPIC_MODEL env."""
    if isinstance(transcript_path, str) and transcript_path:
        family, version, raw = _model_from_transcript(transcript_path)
        if family:
            if _read_persisted_model()[0] is None:
                _write_model_state(family, version, raw, "transcript")
            return family, version
    family, version = _read_persisted_model()
    if family:
        return family, version
    return _parse_model_string(os.environ.get("ANTHROPIC_MODEL", ""))


def _current_model_family() -> str | None:
    return _current_model()[0]


# --- Cache -----------------------------------------------------------------


def _cache_path() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg) if xdg else Path.home() / ".cache"
    return base / "claude-incident-guard" / "decision.json"


def _load_cache() -> dict[str, Any] | None:
    p = _cache_path()
    try:
        with p.open("r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, OSError, json.JSONDecodeError):
        return None


def _save_cache(payload: dict[str, Any]) -> None:
    p = _cache_path()
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".json.tmp")
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(payload, f)
        os.replace(tmp, p)
    except OSError:
        pass


# --- HTTP ------------------------------------------------------------------


def _fetch_json(url: str) -> dict[str, Any] | None:
    """Hit URL with HTTP_TIMEOUT_SECONDS. Return parsed JSON or None on
    ANY failure. Permissive on failure -- broken status page must not
    break Claude Code sessions."""
    try:
        with urllib.request.urlopen(url, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            raw = resp.read()
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed
        _log(f"fetch {url}: response is not a JSON object; ALLOW.")
        return None
    except urllib.error.URLError as exc:
        _log(f"fetch {url} URLError: {exc}; ALLOW (no signal).")
    except (json.JSONDecodeError, OSError) as exc:
        _log(f"fetch {url} parse/IO error: {exc}; ALLOW (no signal).")
    except Exception as exc:  # noqa: BLE001
        _log(f"fetch {url} unexpected {type(exc).__name__}: {exc}; ALLOW.")
    return None


def _cached_or_fetch_raw_incidents() -> list[Any] | None:
    """Return the raw unresolved-incident list (cache hit within TTL, else
    fetch + cache). None means the fetch failed (ALLOW)."""
    cache = _load_cache()
    if cache is not None:
        cached_at = cache.get("cached_at_ns")
        if (
            isinstance(cached_at, int)
            and (time.time_ns() - cached_at) < CACHE_TTL_SECONDS * _NS_PER_SECOND
        ):
            inc = cache.get("incidents")
            if isinstance(inc, list):
                return inc

    data = _fetch_json(UNRESOLVED_URL)
    if data is None:
        return None

    raw = data.get("incidents")
    if not isinstance(raw, list):
        raw = []
    _save_cache({"incidents": raw, "cached_at_ns": time.time_ns()})
    return raw


# --- SessionStart handler --------------------------------------------------


def _session_start_warning(
    incidents: list[dict[str, Any]],
    family: str | None,
    version: str | None = None,
) -> str:
    fam_txt = (f"{family} {version}" if version else family) if family else "unknown"
    rows = "\n".join(_format_incident(i) for i in incidents)
    return (
        "=== CLAUDE INCIDENT GUARD WARNING ===\n"
        "\n"
        "status.claude.com reports an unresolved incident affecting the\n"
        f"model this session uses (in-use model family: {fam_txt}):\n"
        f"{rows}\n"
        "\n"
        "Source:  https://status.claude.com\n"
        "Details: https://status.claude.com/api/v2/incidents/unresolved.json\n"
        "\n"
        "What this means:\n"
        "  - The model this session runs on may be degraded.\n"
        "  - git push, gh pr create, gh pr merge, gh release create/\n"
        "    edit/delete/upload will be refused until the incident clears.\n"
        "\n"
        "Escape hatch (use sparingly):\n"
        "  set INCIDENT_GUARD_DISABLE=1 in this shell session.\n"
        "\n"
        "=== END CLAUDE INCIDENT GUARD WARNING ==="
    )


def _handle_session_start(payload: dict[str, Any] | None = None) -> str:
    payload = payload or {}
    family = _persist_model_family(
        payload.get("model"), payload.get("transcript_path")
    )
    version = _read_persisted_model()[1]

    if _guard_disabled():
        return _allow()
    data = _fetch_json(UNRESOLVED_URL)
    if data is None:
        return _allow()
    blocking = _blocking_incidents(data.get("incidents") or [], family, version)
    if not blocking:
        return _allow()
    return json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": _session_start_warning(blocking, family, version),
        }
    })


# --- PreToolUse handler ----------------------------------------------------


def _format_incident(inc: dict[str, Any]) -> str:
    name = inc.get("name") or "(unnamed)"
    impact = inc.get("impact") or "?"
    started = inc.get("started_at") or "?"
    url = inc.get("shortlink")
    if not url:
        updates = inc.get("incident_updates") or []
        if isinstance(updates, list) and updates and isinstance(updates[0], dict):
            url = updates[0].get("permalink_url")
    if not url:
        url = "https://status.claude.com"
    return f"  - {name}\n    impact={impact} started={started} url={url}"


def _deny_tool(incidents: list[dict[str, Any]], risky_label: str) -> str:
    rows = "\n".join(_format_incident(i) for i in incidents)
    reason = (
        "claude-incident-guard: refusing destructive Bash command because\n"
        "status.claude.com reports an active incident affecting the model\n"
        "this session is using.\n"
        "\n"
        f"Matched: {risky_label}\n"
        "\n"
        f"Active incident(s) implicating the in-use model:\n"
        f"{rows}\n"
        "\n"
        "Options:\n"
        "  1. Wait for the incident to clear (cache refreshes every 30s\n"
        "     against status.claude.com).\n"
        "  2. Run `curl -s https://status.claude.com/api/v2/incidents/unresolved.json`\n"
        "     for current state.\n"
        "  3. Set INCIDENT_GUARD_DISABLE=1 to bypass. Use sparingly."
    )
    return json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    })


def _evaluate_pretooluse_with_cache(
    transcript_path: Any = None,
) -> tuple[bool, list[dict[str, Any]]]:
    raw = _cached_or_fetch_raw_incidents()
    if raw is None:
        return False, []
    family, version = _current_model(transcript_path)
    blocking = _blocking_incidents(raw, family, version)
    return bool(blocking), blocking


def _handle_pretooluse(payload: dict[str, Any]) -> str:
    if _guard_disabled():
        return _allow()

    tool_name = payload.get("tool_name")
    if tool_name != "Bash":
        return _allow()

    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return _allow()

    command = tool_input.get("command")
    if not isinstance(command, str):
        return _allow()

    risky_label = _match_risky(command)
    if risky_label is None:
        return _allow()

    blocked, incidents = _evaluate_pretooluse_with_cache(
        payload.get("transcript_path")
    )
    if not blocked:
        return _allow()

    _log(
        f"PreToolUse: DENY Bash matching {risky_label!r} "
        f"({len(incidents)} incident(s) implicating the in-use model)"
    )
    return _deny_tool(incidents, risky_label)


# --- Dispatch + entry point -----------------------------------------------


def _log(msg: str) -> None:
    print(f"[claude-incident-guard] {msg}", file=sys.stderr)


def _allow() -> str:
    return "{}"


def _decide(payload: dict[str, Any]) -> str:
    event = payload.get("hook_event_name")
    if event == "SessionStart":
        return _handle_session_start(payload)
    if event == "PreToolUse":
        return _handle_pretooluse(payload)
    # Forward-compat: unknown event types ALLOW.
    return _allow()


def main() -> int:
    raw = sys.stdin.read()
    if not raw:
        print(_allow())
        return 0
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        _log(f"invalid JSON on stdin ({exc}); ALLOW.")
        print(_allow())
        return 0
    if not isinstance(data, dict):
        _log(f"stdin parsed to {type(data).__name__}; ALLOW.")
        print(_allow())
        return 0
    print(_decide(data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
