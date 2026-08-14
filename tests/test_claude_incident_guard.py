"""Tests for claude-incident-guard.

Covers:
- SessionStart dispatch: model capture/persist + model-aware warning
- PreToolUse dispatch: non-Bash, safe, risky+no-incident, risky+match,
  risky+other-model, risky+platform, unknown-model fallback, disable-guard
- Risky Bash pattern matching (anchored at command-program position)
- Model family detection from model id strings/objects
- Incident classification: _incident_blocks / _blocking_incidents
- Per-session model persistence (SessionStart -> PreToolUse bridge)
- Transcript model fallback (handles optional SessionStart model field)
- Cache hit / TTL expiry / corrupt-cache silent recompute
- HTTP fetch failure modes all route to ALLOW
- Subprocess dispatch

No real HTTP ever runs -- urllib is patched at the _fetch_json boundary.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
from pathlib import Path

import pytest

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import claude_incident_guard as cig


HOOK_SCRIPT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "claude_incident_guard.py",
)

# Realistic incident names used across tests.
INC_OPUS = {
    "name": "Elevated errors on Claude Opus 4.7",
    "impact": "major",
    "started_at": "2026-06-08T00:00:00Z",
    "shortlink": "https://stspg.io/abc",
}
INC_SONNET = {"name": "Sonnet 4.6 degraded", "impact": "minor"}
INC_HAIKU = {"name": "Haiku 4.5 elevated errors", "impact": "minor"}
INC_MYTHOS_FABLE = {
    "name": "We've suspended access to Claude Mythos 5 and Claude Fable 5",
    "impact": "critical",
    "shortlink": "https://stspg.io/mf",
}
INC_PLATFORM = {"name": "Elevated errors on the Claude API", "impact": "major"}
INC_CLAUDE_CODE = {"name": "Claude Code services issue", "impact": "major"}
INC_UNRELATED = {"name": "Web dashboard slow loading", "impact": "minor"}
INC_SONNET5 = {
    "name": "Elevated errors on Claude Sonnet 5",
    "impact": "minor",
    "started_at": "2026-08-04T06:16:33.835Z",
    "shortlink": "https://stspg.io/f0lj38zvb6qm",
}
INC_FABLE5 = {"name": "Elevated errors on Claude Fable 5", "impact": "minor"}


# ---------- Fixtures ----------------------------------------------------


@pytest.fixture
def isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.delenv("INCIDENT_GUARD_DISABLE", raising=False)
    monkeypatch.delenv("BRAIN_HEALTH_DISABLE_GUARD", raising=False)
    monkeypatch.delenv("ANTHROPIC_MODEL", raising=False)
    return tmp_path


def _stub_unresolved(monkeypatch, incidents):
    payload = {"incidents": incidents}

    def fake(url):
        if url == cig.UNRESOLVED_URL:
            return payload
        return None

    monkeypatch.setattr(cig, "_fetch_json", fake)


def _pretooluse(command="git push origin main"):
    return {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
    }


def _write_transcript(path: Path, model_ids, trailing_lines=()) -> Path:
    lines = [
        json.dumps(
            {
                "type": "assistant",
                "message": {"role": "assistant", "model": mid, "content": []},
            }
        )
        for mid in model_ids
    ]
    lines.extend(trailing_lines)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


# ---------- Model family detection -------------------------------------


@pytest.mark.parametrize(
    "value,expected",
    [
        ("claude-opus-4-8", "opus"),
        ("claude-sonnet-4-6", "sonnet"),
        ("claude-haiku-4-5", "haiku"),
        ("claude-fable-5", "fable"),
        ("claude-mythos-5", "mythos"),
        ("opus", "opus"),
        ("Claude Opus 4.8", "opus"),
        ("gpt-5.4", None),
        ("", None),
        (None, None),
        (42, None),
    ],
)
def test_family_from_model_string(value, expected):
    assert cig._family_from_model_string(value) == expected


@pytest.mark.parametrize(
    "value,expected_family",
    [
        ("claude-opus-4-8", "opus"),
        ({"id": "claude-sonnet-4-6"}, "sonnet"),
        ({"display_name": "Claude Haiku 4.5"}, "haiku"),
        ({"model": "claude-opus-4-8"}, "opus"),
        ({"unrelated": "x"}, None),
        (12345, None),
    ],
)
def test_model_to_string_then_family(value, expected_family):
    assert cig._family_from_model_string(cig._model_to_string(value)) == expected_family


@pytest.mark.parametrize(
    "value,expected",
    [
        ("claude-fable-5", ("fable", "5")),
        ("claude-opus-5", ("opus", "5")),
        ("claude-sonnet-5", ("sonnet", "5")),
        ("claude-mythos-5", ("mythos", "5")),
        ("claude-opus-4-8", ("opus", "4.8")),
        ("claude-sonnet-4-6", ("sonnet", "4.6")),
        ("claude-haiku-4-5-20251001", ("haiku", "4.5")),
        ("claude-3-5-sonnet-20241022", ("sonnet", "3.5")),
        ("Claude Sonnet 4.5", ("sonnet", "4.5")),
        ("Elevated errors on Claude Sonnet 5", ("sonnet", "5")),
        ("opus", ("opus", None)),
        ("gpt-5.4", (None, None)),
        ("", (None, None)),
        (None, (None, None)),
    ],
)
def test_parse_model_string(value, expected):
    assert cig._parse_model_string(value) == expected


# ---------- Incident classification ------------------------------------


def test_incident_blocks_platform_always_blocks():
    for fam in (None, "opus", "sonnet", "haiku"):
        assert cig._incident_blocks("Elevated errors on the Claude API", fam) is True
        assert cig._incident_blocks("Claude Code services issue", fam) is True


def test_incident_blocks_in_use_model_named_blocks():
    assert cig._incident_blocks("Claude Opus 4.7 elevated", "opus") is True
    assert cig._incident_blocks("Sonnet 4.6 degraded", "sonnet") is True


def test_incident_blocks_other_model_does_not_block_when_model_known():
    assert cig._incident_blocks("Claude Opus 4.7 elevated", "sonnet") is False
    assert cig._incident_blocks("Sonnet 4.6 degraded", "opus") is False


def test_incident_blocks_mythos_fable_never_blocks_cc_model():
    name = "We've suspended access to Claude Mythos 5 and Claude Fable 5"
    assert cig._incident_blocks(name, "opus") is False
    assert cig._incident_blocks(name, "sonnet") is False
    assert cig._incident_blocks(name, "haiku") is False
    assert cig._incident_blocks(name, None) is False


def test_incident_blocks_unknown_model_conservative_on_cc_families():
    assert cig._incident_blocks("Claude Opus 4.7 elevated", None) is True
    assert cig._incident_blocks("Sonnet 4.6 degraded", None) is True
    assert cig._incident_blocks("Haiku 4.5 elevated", None) is True


def test_incident_blocks_version_mismatch_within_family():
    name5 = "Elevated errors on Claude Sonnet 5"
    assert cig._incident_blocks(name5, "sonnet", "4.6") is False
    assert cig._incident_blocks(name5, "sonnet", "5") is True
    assert cig._incident_blocks(name5, "sonnet", None) is True
    assert cig._incident_blocks("Sonnet 4.6 degraded", "sonnet", "4.6") is True
    assert cig._incident_blocks("Claude Sonnet 4 degraded", "sonnet", "4.6") is True
    assert cig._incident_blocks("Elevated errors on Claude Opus 4.7", "opus", "4.8") is False
    assert cig._incident_blocks("Elevated errors on Claude Opus 4.7", "opus", "4.7") is True


def test_incident_blocks_version_read_for_in_use_family_only():
    name = "Elevated errors on Claude Opus 4.1 and Claude Sonnet 5"
    assert cig._incident_blocks(name, "sonnet", "5") is True
    assert cig._incident_blocks(name, "sonnet", "4.6") is False
    assert cig._incident_blocks(name, "opus", "4.1") is True
    assert cig._incident_blocks(name, "opus", "4.8") is False


def test_incident_blocks_fable5_session_gated_by_fable_incidents():
    assert cig._incident_blocks("Elevated errors on Claude Fable 5", "fable", "5") is True
    assert cig._incident_blocks(INC_MYTHOS_FABLE["name"], "fable", "5") is True


def test_incident_blocks_unrelated_never_blocks():
    for fam in (None, "opus", "sonnet"):
        assert cig._incident_blocks("Web dashboard slow loading", fam) is False
        assert cig._incident_blocks("Stripe billing issue", fam) is False


def test_blocking_incidents_filters_list_for_in_use_family():
    incidents = [INC_OPUS, INC_SONNET, INC_MYTHOS_FABLE, INC_UNRELATED]
    opus = cig._blocking_incidents(incidents, "opus")
    assert [i["name"] for i in opus] == [INC_OPUS["name"]]
    sonnet = cig._blocking_incidents(incidents, "sonnet")
    assert [i["name"] for i in sonnet] == [INC_SONNET["name"]]


def test_blocking_incidents_unknown_model_keeps_cc_drops_mythos_fable():
    incidents = [INC_OPUS, INC_SONNET, INC_HAIKU, INC_MYTHOS_FABLE, INC_UNRELATED]
    matched = cig._blocking_incidents(incidents, None)
    names = [i["name"] for i in matched]
    assert INC_OPUS["name"] in names
    assert INC_SONNET["name"] in names
    assert INC_HAIKU["name"] in names
    assert INC_MYTHOS_FABLE["name"] not in names
    assert INC_UNRELATED["name"] not in names


def test_blocking_incidents_handles_missing_or_malformed():
    incidents = [{}, {"name": None}, {"name": 42}, "not a dict", None, INC_OPUS]
    matched = cig._blocking_incidents(incidents, None)
    assert len(matched) == 1
    assert "Opus" in matched[0]["name"]


def test_blocking_incidents_empty_or_none():
    assert cig._blocking_incidents([], "opus") == []
    assert cig._blocking_incidents(None, "opus") == []


# ---------- Per-session model persistence ------------------------------


def test_persist_and_read_model_family_roundtrip(isolated):
    assert cig._persist_model_family("claude-opus-4-8") == "opus"
    assert cig._read_persisted_model_family() == "opus"


def test_persist_unknown_clears_family(isolated):
    cig._persist_model_family("claude-opus-4-8")
    assert cig._read_persisted_model_family() == "opus"
    assert cig._persist_model_family("gpt-5.4") is None
    assert cig._read_persisted_model_family() is None


def test_current_model_family_prefers_persisted_then_env(isolated, monkeypatch):
    assert cig._current_model_family() is None
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-sonnet-4-6")
    assert cig._current_model_family() == "sonnet"
    cig._persist_model_family("claude-opus-4-8")
    assert cig._current_model_family() == "opus"


def test_read_persisted_model_family_missing_file(isolated):
    assert cig._read_persisted_model_family() is None


def test_persist_records_version_raw_and_source(isolated):
    assert cig._persist_model_family("claude-sonnet-4-6") == "sonnet"
    assert cig._read_persisted_model() == ("sonnet", "4.6")
    state = json.loads(cig._model_state_path().read_text(encoding="utf-8"))
    assert state["raw"] == "claude-sonnet-4-6"
    assert state["source"] == "session_start"


def test_persist_falls_back_to_transcript_when_model_absent(isolated, tmp_path):
    transcript = _write_transcript(tmp_path / "t.jsonl", ["claude-fable-5"])
    assert cig._persist_model_family(None, str(transcript)) == "fable"
    assert cig._read_persisted_model() == ("fable", "5")
    state = json.loads(cig._model_state_path().read_text(encoding="utf-8"))
    assert state["source"] == "transcript"
    assert state["raw"] == "claude-fable-5"


# ---------- SessionStart handler ---------------------------------------


def test_session_start_no_incidents_allows(monkeypatch, isolated):
    _stub_unresolved(monkeypatch, [])
    assert cig._handle_session_start({"model": "claude-opus-4-8"}) == "{}"


def test_session_start_captures_model_family(monkeypatch, isolated):
    _stub_unresolved(monkeypatch, [])
    cig._handle_session_start({"model": "claude-sonnet-4-6"})
    assert cig._read_persisted_model_family() == "sonnet"


def test_session_start_blocking_incident_warns(monkeypatch, isolated):
    _stub_unresolved(monkeypatch, [INC_OPUS])
    out = cig._handle_session_start({"model": "claude-opus-4-7"})
    data = json.loads(out)
    assert data["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    ctx = data["hookSpecificOutput"]["additionalContext"]
    assert "Opus 4.7" in ctx
    assert "status.claude.com" in ctx


def test_session_start_mythos_fable_does_not_warn_for_opus(monkeypatch, isolated):
    _stub_unresolved(monkeypatch, [INC_MYTHOS_FABLE])
    assert cig._handle_session_start({"model": "claude-opus-4-8"}) == "{}"


def test_session_start_other_model_incident_does_not_warn(monkeypatch, isolated):
    _stub_unresolved(monkeypatch, [INC_OPUS])
    assert cig._handle_session_start({"model": "claude-sonnet-4-6"}) == "{}"


def test_session_start_platform_incident_warns_any_model(monkeypatch, isolated):
    _stub_unresolved(monkeypatch, [INC_PLATFORM])
    out = cig._handle_session_start({"model": "claude-sonnet-4-6"})
    assert json.loads(out)["hookSpecificOutput"]["hookEventName"] == "SessionStart"


def test_session_start_disable_guard_short_circuits_but_persists(monkeypatch, isolated):
    monkeypatch.setenv("INCIDENT_GUARD_DISABLE", "1")
    _stub_unresolved(monkeypatch, [INC_OPUS])
    assert cig._handle_session_start({"model": "claude-opus-4-8"}) == "{}"
    assert cig._read_persisted_model_family() == "opus"


def test_session_start_legacy_disable_env_also_works(monkeypatch, isolated):
    monkeypatch.setenv("BRAIN_HEALTH_DISABLE_GUARD", "1")
    _stub_unresolved(monkeypatch, [INC_OPUS])
    assert cig._handle_session_start({"model": "claude-opus-4-8"}) == "{}"


def test_session_start_fetch_failure_allows(monkeypatch, isolated):
    monkeypatch.setattr(cig, "_fetch_json", lambda url: None)
    assert cig._handle_session_start({"model": "claude-opus-4-8"}) == "{}"


def test_session_start_no_payload_allows(monkeypatch, isolated):
    _stub_unresolved(monkeypatch, [])
    assert cig._handle_session_start() == "{}"


# ---------- PreToolUse handler -----------------------------------------


def test_pretooluse_non_bash_allows(monkeypatch, isolated):
    _stub_unresolved(monkeypatch, [INC_OPUS])
    out = cig._handle_pretooluse(
        {"hook_event_name": "PreToolUse", "tool_name": "Edit",
         "tool_input": {"file_path": "/tmp/x.py"}}
    )
    assert out == "{}"


def test_pretooluse_bash_safe_command_allows(monkeypatch, isolated):
    calls = {"n": 0}

    def counting(url):
        calls["n"] += 1
        return {"incidents": []}

    monkeypatch.setattr(cig, "_fetch_json", counting)
    out = cig._handle_pretooluse(
        {"hook_event_name": "PreToolUse", "tool_name": "Bash",
         "tool_input": {"command": "git status"}}
    )
    assert out == "{}"
    assert calls["n"] == 0, "safe commands must not hit network"


def test_pretooluse_risky_no_incident_allows(monkeypatch, isolated):
    _stub_unresolved(monkeypatch, [])
    assert cig._handle_pretooluse(_pretooluse()) == "{}"


def test_pretooluse_risky_in_use_model_incident_denies(monkeypatch, isolated):
    cig._persist_model_family("claude-opus-4-7")
    _stub_unresolved(monkeypatch, [INC_OPUS])
    out = cig._handle_pretooluse(_pretooluse())
    data = json.loads(out)
    assert data["hookSpecificOutput"]["permissionDecision"] == "deny"
    reason = data["hookSpecificOutput"]["permissionDecisionReason"]
    assert "Opus 4.7" in reason
    assert "git push" in reason
    assert "https://stspg.io/abc" in reason


def test_pretooluse_risky_other_model_incident_allows(monkeypatch, isolated):
    cig._persist_model_family("claude-sonnet-4-6")
    _stub_unresolved(monkeypatch, [INC_OPUS])
    assert cig._handle_pretooluse(_pretooluse()) == "{}"


def test_pretooluse_risky_mythos_fable_allows(monkeypatch, isolated):
    cig._persist_model_family("claude-opus-4-8")
    _stub_unresolved(monkeypatch, [INC_MYTHOS_FABLE])
    assert cig._handle_pretooluse(_pretooluse()) == "{}"


def test_pretooluse_risky_mythos_fable_allows_unknown_model(monkeypatch, isolated):
    _stub_unresolved(monkeypatch, [INC_MYTHOS_FABLE])
    assert cig._handle_pretooluse(_pretooluse()) == "{}"


def test_pretooluse_risky_unknown_model_cc_incident_denies(monkeypatch, isolated):
    _stub_unresolved(monkeypatch, [INC_OPUS])
    out = cig._handle_pretooluse(_pretooluse())
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_pretooluse_risky_platform_incident_denies_any_model(monkeypatch, isolated):
    cig._persist_model_family("claude-sonnet-4-6")
    _stub_unresolved(monkeypatch, [INC_PLATFORM])
    out = cig._handle_pretooluse(_pretooluse())
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_pretooluse_risky_unrelated_incident_allows(monkeypatch, isolated):
    cig._persist_model_family("claude-opus-4-8")
    _stub_unresolved(monkeypatch, [INC_UNRELATED])
    assert cig._handle_pretooluse(_pretooluse()) == "{}"


def test_pretooluse_disable_guard_short_circuits(monkeypatch, isolated):
    monkeypatch.setenv("INCIDENT_GUARD_DISABLE", "1")
    cig._persist_model_family("claude-opus-4-8")
    _stub_unresolved(monkeypatch, [INC_OPUS])
    assert cig._handle_pretooluse(_pretooluse()) == "{}"


def test_pretooluse_malformed_tool_input_allows(monkeypatch, isolated):
    out = cig._handle_pretooluse(
        {"hook_event_name": "PreToolUse", "tool_name": "Bash",
         "tool_input": "not a dict"}
    )
    assert out == "{}"


def test_pretooluse_missing_command_allows(monkeypatch, isolated):
    out = cig._handle_pretooluse(
        {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {}}
    )
    assert out == "{}"


# ---------- Transcript model fallback ----------------------------------


def test_pretooluse_sonnet5_incident_fable5_session_allows(
    monkeypatch, isolated, tmp_path
):
    """An incident for one model family must not block a session on a
    different family when the transcript makes the session's model clear."""
    _stub_unresolved(monkeypatch, [INC_SONNET5])
    cig._handle_session_start(
        {"source": "startup", "transcript_path": str(tmp_path / "empty.jsonl")}
    )
    assert cig._read_persisted_model_family() is None
    transcript = _write_transcript(tmp_path / "t.jsonl", ["claude-fable-5"])
    payload = _pretooluse("gh pr merge 142 --squash")
    payload["transcript_path"] = str(transcript)
    assert cig._handle_pretooluse(payload) == "{}"


def test_pretooluse_sonnet5_incident_sonnet5_session_denies(
    monkeypatch, isolated, tmp_path
):
    _stub_unresolved(monkeypatch, [INC_SONNET5])
    transcript = _write_transcript(tmp_path / "t.jsonl", ["claude-sonnet-5"])
    payload = _pretooluse("gh pr merge 142 --squash")
    payload["transcript_path"] = str(transcript)
    out = cig._handle_pretooluse(payload)
    data = json.loads(out)
    assert data["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "Sonnet 5" in data["hookSpecificOutput"]["permissionDecisionReason"]


def test_pretooluse_version_mismatch_same_family_allows(monkeypatch, isolated):
    cig._persist_model_family("claude-sonnet-4-6")
    _stub_unresolved(monkeypatch, [INC_SONNET5])
    assert cig._handle_pretooluse(_pretooluse()) == "{}"


def test_model_from_transcript_newest_assistant_entry_wins(isolated, tmp_path):
    transcript = _write_transcript(
        tmp_path / "t.jsonl", ["claude-sonnet-4-6", "claude-fable-5"]
    )
    assert cig._model_from_transcript(str(transcript)) == (
        "fable", "5", "claude-fable-5"
    )


def test_model_from_transcript_ignores_model_strings_in_content(
    isolated, tmp_path
):
    decoy_user_line = json.dumps(
        {
            "type": "user",
            "message": {
                "role": "user",
                "content": 'test fixture says "model": "claude-opus-4-8" here',
            },
        }
    )
    transcript = _write_transcript(
        tmp_path / "t.jsonl",
        ["claude-fable-5"],
        trailing_lines=[decoy_user_line, '{"model" truncated garbage'],
    )
    assert cig._model_from_transcript(str(transcript)) == (
        "fable", "5", "claude-fable-5"
    )


def test_model_from_transcript_unavailable_is_unknown(isolated, tmp_path):
    assert cig._model_from_transcript(str(tmp_path / "absent.jsonl")) == (
        None, None, ""
    )
    assert cig._model_from_transcript(None) == (None, None, "")
    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    assert cig._model_from_transcript(str(empty)) == (None, None, "")


# ---------- Risky pattern matching -------------------------------------


@pytest.mark.parametrize(
    "command,expected_label",
    [
        ("git push origin main", "git push"),
        ("git push", "git push"),
        ("gh pr create --title x", "gh pr create"),
        ("gh pr merge 9 --squash", "gh pr merge"),
        ("gh release create v1.0.0", "gh release create/edit/delete/upload"),
        ("gh release edit v1.0.0 --draft", "gh release create/edit/delete/upload"),
        ("gh release delete v0.1.0 --yes", "gh release create/edit/delete/upload"),
        ("gh release upload v1.0.0 file.tar.gz", "gh release create/edit/delete/upload"),
    ],
)
def test_match_risky_direct_invocations(command, expected_label):
    assert cig._match_risky(command) == expected_label


@pytest.mark.parametrize(
    "command",
    [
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
    ],
)
def test_match_risky_safe_commands(command):
    assert cig._match_risky(command) is None


def test_match_risky_prose_in_quotes_allows():
    assert cig._match_risky('echo "reminder: git push later"') is None
    assert (
        cig._match_risky("python mailbox.py --body 'do not git push tonight'")
        is None
    )


def test_match_risky_chained_commands_match():
    assert cig._match_risky("cd /tmp && git push origin main") == "git push"


def test_match_risky_bash_c_form_matches():
    assert cig._match_risky("bash -c 'git push'") == "git push"


def test_match_risky_command_substitution_matches():
    assert cig._match_risky("echo $(git push)") == "git push"
    assert cig._match_risky("echo `gh pr create`") == "gh pr create"


# ---------- Cache ------------------------------------------------------


def test_cache_hit_reuses_fetch(monkeypatch, isolated):
    calls = {"n": 0}

    def counting(url):
        calls["n"] += 1
        return {"incidents": [INC_OPUS]}

    monkeypatch.setattr(cig, "_fetch_json", counting)
    b1, _ = cig._evaluate_pretooluse_with_cache()
    b2, _ = cig._evaluate_pretooluse_with_cache()
    assert calls["n"] == 1
    assert b1 is True and b2 is True


def test_cache_invalidates_after_ttl(monkeypatch, isolated):
    calls = {"n": 0}

    def counting(url):
        calls["n"] += 1
        return {"incidents": []}

    monkeypatch.setattr(cig, "_fetch_json", counting)
    cig._evaluate_pretooluse_with_cache()

    cache_path = cig._cache_path()
    payload = json.loads(cache_path.read_text(encoding="utf-8"))
    payload["cached_at_ns"] = (
        time.time_ns() - (cig.CACHE_TTL_SECONDS + 5) * 1_000_000_000
    )
    cache_path.write_text(json.dumps(payload), encoding="utf-8")

    cig._evaluate_pretooluse_with_cache()
    assert calls["n"] == 2, "stale cache must trigger refetch"


def test_cache_corrupt_silently_recomputes(monkeypatch, isolated):
    monkeypatch.setattr(cig, "_fetch_json", lambda url: {"incidents": []})
    cache_path = cig._cache_path()
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text("not json {{{", encoding="utf-8")

    blocked, _ = cig._evaluate_pretooluse_with_cache()
    assert blocked is False
    parsed = json.loads(cache_path.read_text(encoding="utf-8"))
    assert parsed["incidents"] == []
    assert "cached_at_ns" in parsed


def test_cache_not_written_on_fetch_failure(monkeypatch, isolated):
    monkeypatch.setattr(cig, "_fetch_json", lambda url: None)
    blocked, incidents = cig._evaluate_pretooluse_with_cache()
    assert blocked is False and incidents == []
    assert not cig._cache_path().exists()


def test_cache_recomputes_decision_per_model(monkeypatch, isolated):
    calls = {"n": 0}

    def counting(url):
        calls["n"] += 1
        return {"incidents": [INC_OPUS]}

    monkeypatch.setattr(cig, "_fetch_json", counting)

    cig._persist_model_family("claude-opus-4-7")
    blocked_opus, _ = cig._evaluate_pretooluse_with_cache()
    cig._persist_model_family("claude-sonnet-4-6")
    blocked_sonnet, _ = cig._evaluate_pretooluse_with_cache()

    assert calls["n"] == 1, "second eval must reuse the cached raw list"
    assert blocked_opus is True
    assert blocked_sonnet is False


# ---------- HTTP fetch failure modes -----------------------------------


def test_fetch_json_url_error_returns_none(monkeypatch):
    def boom(url, timeout):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(cig.urllib.request, "urlopen", boom)
    assert cig._fetch_json("https://example.com/x") is None


def test_fetch_json_parse_error_returns_none(monkeypatch):
    class _MockResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"not json {{{"

    monkeypatch.setattr(
        cig.urllib.request, "urlopen", lambda url, timeout: _MockResp()
    )
    assert cig._fetch_json("https://example.com/x") is None


def test_fetch_json_non_dict_response_returns_none(monkeypatch):
    class _MockResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"[]"

    monkeypatch.setattr(
        cig.urllib.request, "urlopen", lambda url, timeout: _MockResp()
    )
    assert cig._fetch_json("https://example.com/x") is None


def test_fetch_json_unexpected_exception_returns_none(monkeypatch):
    def boom(url, timeout):
        raise RuntimeError("boom")

    monkeypatch.setattr(cig.urllib.request, "urlopen", boom)
    assert cig._fetch_json("https://example.com/x") is None


# ---------- Subprocess dispatch ----------------------------------------


def _run_hook(payload, env_extra=None):
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        [sys.executable, HOOK_SCRIPT],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=False,
        env=env,
    )
    assert proc.returncode == 0, f"hook exited {proc.returncode}; stderr: {proc.stderr}"
    out = proc.stdout.strip()
    return json.loads(out) if out else {}


def test_subprocess_unknown_event_allows():
    out = _run_hook({"hook_event_name": "WeirdNewEvent"})
    assert out == {}


def test_subprocess_empty_stdin_allows():
    proc = subprocess.run(
        [sys.executable, HOOK_SCRIPT],
        input="",
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0


def test_subprocess_invalid_json_allows():
    proc = subprocess.run(
        [sys.executable, HOOK_SCRIPT],
        input="not json {{{",
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stdout.strip() == "{}"


def test_subprocess_disable_guard_allows(tmp_path):
    out = _run_hook(
        {"hook_event_name": "PreToolUse", "tool_name": "Bash",
         "tool_input": {"command": "git push origin main"}},
        env_extra={
            "INCIDENT_GUARD_DISABLE": "1",
            "XDG_CACHE_HOME": str(tmp_path),
        },
    )
    assert out == {}


def test_subprocess_legacy_disable_env_allows(tmp_path):
    out = _run_hook(
        {"hook_event_name": "PreToolUse", "tool_name": "Bash",
         "tool_input": {"command": "git push origin main"}},
        env_extra={
            "BRAIN_HEALTH_DISABLE_GUARD": "1",
            "XDG_CACHE_HOME": str(tmp_path),
        },
    )
    assert out == {}
