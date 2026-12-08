#!/usr/bin/env python3
"""Hypothesis property-based tests for role_sandbox.py and role_session.py.

Covers historical bug IDs GG-35 through GG-37.
"""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import tomllib

from hypothesis import given, settings, strategies as st
import pytest

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import role_sandbox
import role_session


def _valid_role_st() -> st.SearchStrategy[str]:
    return st.one_of(
        st.builds(lambda n: f"auditor{n}", st.integers(1, 50)),
        st.sampled_from(["factcheck", "adjudicator", "reviewer"]),
    )


def _invalid_role_st() -> st.SearchStrategy[str]:
    return st.one_of(
        st.sampled_from(["auditor", "auditor0", "auditor01", "inputs", "scratch", "leader", "judge", "auditor-1"]),
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=1, max_size=12).filter(
            lambda s: s not in {"factcheck", "adjudicator", "reviewer"}
            and not (s.startswith("auditor") and s[7:].isdigit() and not s[7:].startswith("0"))
        ),
    )


def _slug_st(min_size: int = 1, max_size: int = 10) -> st.SearchStrategy[str]:
    return st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789_-", min_size=min_size, max_size=max_size).filter(
        lambda s: s[0].isalpha() and s[-1].isalnum()
    )


def _extract_pairs(argv: list[str], flag: str) -> list[tuple[str, str]]:
    out = []
    i = 0
    while i < len(argv):
        if argv[i] == flag and i + 2 < len(argv):
            out.append((argv[i + 1], argv[i + 2]))
            i += 3
        else:
            i += 1
    return out


def _extract_single(argv: list[str], flag: str) -> list[str]:
    return [argv[i + 1] for i in range(len(argv) - 1) if argv[i] == flag]


# ---------------------------------------------------------------------------
# GG-35: Sandbox confinement, symlink/hardlink/FIFO guards, freeze, hidden siblings
# ---------------------------------------------------------------------------


@settings(deadline=None, max_examples=25)
@given(
    role=_valid_role_st(),
    bad_role=_invalid_role_st(),
    escape_kind=st.sampled_from([
        "valid", "bad_role", "wrong_scratch", "missing_case_json",
        "symlink_scratch", "symlink_out", "fifo_in_scratch", "fifo_in_out",
        "hardlink_in_scratch", "hardlink_in_out",
    ]),
    nested=st.booleans(),
)
def test_gg35_role_paths_guards_against_redirects_fifos_and_hardlinks(role, bad_role, escape_kind, nested):
    """GG-35 (49b0f8b8a53, 354f355c22a, 7438bc4eecc): role_paths rejects bad role names, missing case.json, symlinks, FIFOs, and hardlinks."""
    with tempfile.TemporaryDirectory() as td:
        case = Path(td).resolve() / "case"
        case.mkdir()
        target_name = bad_role if escape_kind == "bad_role" else role
        out = case / target_name
        scratch = case / "scratch" / target_name
        if escape_kind != "missing_case_json":
            (case / "case.json").write_text("{}", encoding="utf-8")

        if escape_kind == "symlink_scratch":
            real = case / "real_scratch"
            real.mkdir()
            scratch.parent.mkdir(parents=True, exist_ok=True)
            scratch.symlink_to(real, target_is_directory=True)
            out.mkdir()
        elif escape_kind == "symlink_out":
            real = case / "real_out"
            real.mkdir()
            out.symlink_to(real, target_is_directory=True)
            scratch.mkdir(parents=True)
        else:
            out.mkdir(parents=True, exist_ok=True)
            scratch.mkdir(parents=True, exist_ok=True)

        if escape_kind == "wrong_scratch":
            scratch = case / "other_scratch" / target_name
            scratch.mkdir(parents=True, exist_ok=True)
        elif escape_kind in ("fifo_in_scratch", "fifo_in_out"):
            base = scratch if escape_kind == "fifo_in_scratch" else out
            parent = base / "sub" if nested else base
            parent.mkdir(parents=True, exist_ok=True)
            os.mkfifo(parent / "pipe")
        elif escape_kind in ("hardlink_in_scratch", "hardlink_in_out"):
            host_file = case / "host_witness.txt"
            host_file.write_text("do not mutate", encoding="utf-8")
            base = scratch if escape_kind == "hardlink_in_scratch" else out
            parent = base / "sub" if nested else base
            parent.mkdir(parents=True, exist_ok=True)
            os.link(host_file, parent / "linked.txt")

        if escape_kind == "valid":
            got_scratch, got_out = role_sandbox.role_paths(scratch, out)
            assert got_scratch == scratch.resolve()
            assert got_out == out.resolve()
        else:
            with pytest.raises(ValueError):
                role_sandbox.role_paths(scratch, out)


@settings(deadline=None, max_examples=30)
@given(
    focused=st.booleans(),
    route_path=st.sampled_from([None, "direct", "expanded"]),
    has_blind=st.booleans(),
    has_stop=st.booleans(),
    role=st.sampled_from(["auditor1", "auditor2", "auditor3", "factcheck", "adjudicator", "reviewer"]),
    sealed_subset=st.sets(st.sampled_from(["auditor1", "auditor2", "factcheck", "adjudicator", "reviewer"])),
    extra_siblings=st.lists(_slug_st(min_size=2, max_size=8), min_size=1, max_size=3, unique=True),
)
def test_gg35_command_guards_bwrap_flags_and_hidden_siblings(
    focused, route_path, has_blind, has_stop, role, sealed_subset, extra_siblings
):
    """GG-35 (49b0f8b8a53, 7438bc4eecc, 461f1d3cc77, 4307903fbef): command enforces STOP/seal/freeze guards, bwrap isolation, and sibling hiding."""
    lanes = ["auditor1", "auditor2"]
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        runtime = root / "runtime"
        runtime.mkdir()
        case = root / "case"
        case.mkdir()
        (case / "inputs").mkdir()
        for name in [*lanes, "auditor3", "factcheck", "adjudicator", "reviewer"]:
            (case / name).mkdir()
            (case / "scratch" / name).mkdir(parents=True)
        for sib in extra_siblings:
            if sib not in {"inputs", "scratch", *lanes, "auditor3", "factcheck", "adjudicator", "reviewer"}:
                (case / sib).mkdir(exist_ok=True)

        (case / "case.json").write_text(json.dumps({"focused": focused, "lanes": lanes}), encoding="utf-8")
        if has_stop:
            (root / "STOP").write_text("stop", encoding="utf-8")
        if sealed_subset:
            (case / "SEAL.json").write_text(json.dumps({k: {} for k in sealed_subset}), encoding="utf-8")
        if route_path is not None:
            (case / "route.json").write_text(json.dumps({"path": route_path}), encoding="utf-8")
        if has_blind:
            (case / "blind.json").write_text("{}", encoding="utf-8")

        # Sensitive focused-case metadata files that must be masked on non-adjudicator/non-reviewer roles
        sensitive_files = [
            "state.json", "gate-v1.json", "decision-v1.json", "SEAL-v1.json",
        ]
        for fname in sensitive_files:
            (case / fname).write_text("{}", encoding="utf-8")

        out = case / role
        scratch = case / "scratch" / role

        # Compute exact expected rejection conditions matching role_sandbox.command contract
        route = {"path": route_path} if (focused and route_path is not None) else {}
        expected_visible: set[str] = set()
        if role in ("adjudicator", "reviewer"):
            expected_visible.update(["auditor1", "factcheck"] if route.get("path") == "direct" else lanes)
            if focused:
                expected_visible.add("factcheck")
            if role == "reviewer" and route.get("path") != "direct":
                expected_visible.add("adjudicator")

        should_fail = (
            has_stop
            or (focused and role == "factcheck" and has_blind)
            or (focused and role == "auditor1" and bool(route))
            or (focused and role in ("auditor2", "adjudicator") and route.get("path") != "expanded")
            or (role not in {*lanes, *(["factcheck"] if focused else []), "adjudicator", "reviewer"})
            or (role in sealed_subset)
            or (role in ("adjudicator", "reviewer") and not (expected_visible <= sealed_subset))
        )

        if should_fail:
            with pytest.raises(ValueError):
                role_sandbox.command(runtime, scratch, out, sys.executable)
            return

        argv = role_sandbox.command(runtime, scratch, out, sys.executable)
        assert argv[0] == "bwrap"
        for required_flag in ("--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--clearenv"):
            assert required_flag in argv
        assert ("--cap-drop", "ALL") in list(zip(argv, argv[1:]))
        assert ("--remount-ro", "/") in list(zip(argv, argv[1:]))

        # --bind must ONLY mount runtime -> /run/radar, scratch -> scratch, and out -> out
        binds = _extract_pairs(argv, "--bind")
        assert set(binds) == {
            (str(runtime), "/run/radar"),
            (str(scratch), str(scratch)),
            (str(out), str(out)),
        }

        # Every sibling dir in case outside {"inputs", role, *expected_visible} gets --tmpfs + --remount-ro
        tmpfs_dirs = set(_extract_single(argv, "--tmpfs"))
        remount_ro = set(_extract_single(argv, "--remount-ro"))
        for entry in case.iterdir():
            if entry.is_dir():
                if entry.name in {"inputs", role, *expected_visible}:
                    assert str(entry) not in tmpfs_dirs
                else:
                    assert str(entry) in tmpfs_dirs
                    assert str(entry) in remount_ro

        # Focused non-adjudicator/non-reviewer roles bind /dev/null over sensitive metadata files
        ro_binds = set(_extract_pairs(argv, "--ro-bind"))
        if focused and role not in ("adjudicator", "reviewer"):
            for entry in case.iterdir():
                if entry.is_file() and (
                    entry.name in ("state.json", "route.json", "blind.json")
                    or entry.name.startswith(("gate", "decision", "SEAL-v"))
                ):
                    assert ("/dev/null", str(entry)) in ro_binds


# ---------------------------------------------------------------------------
# GG-36: Tool-cache / home / git-config isolation & gateway_config TOML serialization
# ---------------------------------------------------------------------------


# Note: BMP characters excluding DEL (\x7f) and surrogates.
# Non-BMP keys (e.g. \U0001f600) and literal \x7f values expose latent TOML escaping bugs
# in role_sandbox.gateway_config (reported separately).
_SAFE_TOML_STR = st.text(
    alphabet=st.characters(
        min_codepoint=0x20,
        max_codepoint=0x10FFFF,
        blacklist_categories=("Cs",),
    ),
    min_size=0,
    max_size=20,
).map(lambda s: s + '\\"\n\t\x7f' if len(s) % 5 == 0 else s)

_SAFE_TOML_KEY = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-./ \u00e9\U0001f600",
    min_size=1,
    max_size=14,
)

_TOML_LEAF = st.one_of(
    _SAFE_TOML_STR,
    st.integers(-100000, 100000),
    st.booleans(),
)

_TOML_VALUE = st.recursive(
    _TOML_LEAF,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(_SAFE_TOML_KEY, children, max_size=3),
    ),
    max_leaves=10,
)


def _to_toml_inline(item: object) -> str:
    def _tstr(s: str) -> str:
        return json.dumps(s, ensure_ascii=False).replace("\x7f", "\\u007f")

    if isinstance(item, dict):
        return "{" + ", ".join(f"{_tstr(k)} = {_to_toml_inline(v)}" for k, v in item.items()) + "}"
    if isinstance(item, list):
        return "[" + ", ".join(_to_toml_inline(v) for v in item) + "]"
    if isinstance(item, str):
        return _tstr(item)
    return json.dumps(item, ensure_ascii=False)


@settings(deadline=None, max_examples=50)
@given(
    magpie=st.dictionaries(_SAFE_TOML_KEY, _TOML_VALUE, min_size=1, max_size=5),
    secret_val=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=6, max_size=16),
)
def test_gg36_gateway_config_toml_roundtrip_and_zero_secret_leakage(magpie, secret_val):
    """GG-36 (2b6ca6336bb, 152b6fb467e, 7438bc4eecc, uncommitted): gateway_config isolates magpie config with 0o700 mode and leaks zero decoys."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        op_home = root / "operator-codex"
        op_home.mkdir()
        raw_toml = (
            f"model_providers.magpie = {_to_toml_inline(magpie)}\n"
            f'[mcp_servers.private]\ntoken = "{secret_val}"\n'
            f'[hooks]\npre = "{secret_val}"\n'
            f'[model_providers.other]\napi_key = "{secret_val}"\n'
        )
        # Sanity check our test input itself parses cleanly
        assert tomllib.loads(raw_toml)["model_providers"]["magpie"] == magpie
        (op_home / "config.toml").write_text(raw_toml, encoding="utf-8")

        runtime = root / "runtime"
        runtime.mkdir()
        with pytest.MonkeyPatch.context() as mp:
            mp.setenv("CODEX_HOME", str(op_home))
            role_sandbox.gateway_config(runtime)

        codex_dir = runtime / ".codex"
        assert stat.S_IMODE(codex_dir.lstat().st_mode) == 0o700
        out_text = (codex_dir / "config.toml").read_text(encoding="utf-8")
        parsed = tomllib.loads(out_text)
        assert parsed == {"model_providers": {"magpie": magpie}}
        assert "mcp_servers" not in parsed
        assert "hooks" not in parsed
        assert set(parsed["model_providers"].keys()) == {"magpie"}


@settings(deadline=None, max_examples=20)
@given(
    role=st.sampled_from(["auditor1", "auditor2", "factcheck"]),
    case_slug=_slug_st(min_size=2, max_size=10),
)
def test_gg36_sandbox_isolates_caches_home_and_git_config(role, case_slug):
    """GG-36 (dcd1e3933e6, 9fab4cf50f3, 7438bc4eecc): command confines all tool caches under scratch/.cache and neutralizes HOME/git config."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        runtime = root / "runtime"
        runtime.mkdir()
        case = root / case_slug
        (case / "inputs").mkdir(parents=True)
        (case / role).mkdir()
        scratch = case / "scratch" / role
        scratch.mkdir(parents=True)
        (case / "case.json").write_text(json.dumps({"focused": role == "factcheck", "lanes": ["auditor1", "auditor2"]}), encoding="utf-8")

        argv = role_sandbox.command(runtime, scratch, case / role, sys.executable)
        env_map = dict(_extract_pairs(argv, "--setenv"))

        cache_prefix = str(scratch / ".cache")
        for var in ("XDG_CACHE_HOME", "GOPATH", "GOMODCACHE", "npm_config_cache", "npm_config_prefix", "PIP_CACHE_DIR", "UV_CACHE_DIR"):
            assert env_map[var].startswith(cache_prefix), (var, env_map[var], cache_prefix)
        assert env_map["HOME"] == "/run/radar"
        assert env_map["CODEX_HOME"] == "/run/radar/.codex"
        assert env_map["GIT_CONFIG_GLOBAL"] == "/dev/null"
        assert env_map["GIT_CONFIG_NOSYSTEM"] == "1"


# ---------------------------------------------------------------------------
# GG-37: Watch loop detection (period 1/2/3), non-dict JSON, tokens, nofollow
# ---------------------------------------------------------------------------


_SAFE_PARTIAL_EVENT = st.one_of(
    st.text(min_size=0, max_size=80),
    st.one_of(
        st.none(),
        st.booleans(),
        st.integers(-1000, 1000),
        st.floats(allow_nan=False, allow_infinity=False),
        st.text(max_size=20),
        st.lists(st.integers(0, 10), max_size=4),
    ).map(json.dumps),
    st.fixed_dictionaries(
        {},
        optional={
            "type": st.sampled_from(["thread.started", "item.started", "item.completed", "turn.completed", None, 123]),
            "thread_id": st.one_of(st.none(), st.text(max_size=12)),
            "response": st.one_of(st.none(), st.just({}), st.integers(-5, 5), st.text(max_size=8), st.lists(st.integers(), max_size=2)),
            "item": st.one_of(
                st.none(),
                st.integers(-5, 5),
                st.text(max_size=8),
                st.lists(st.integers(), max_size=2),
                st.fixed_dictionaries(
                    {},
                    optional={
                        "type": st.sampled_from(["command_execution", "mcp_tool_call", "agent_message", None]),
                        "command": st.one_of(st.none(), st.text(max_size=20)),
                        "tool": st.one_of(st.none(), st.text(max_size=20)),
                    },
                ),
            ),
            "usage": st.one_of(
                st.none(),
                st.just({}),
                st.integers(-5, 5),
                st.fixed_dictionaries({
                    "input_tokens": st.one_of(st.integers(-5, 50), st.text(max_size=6), st.booleans(), st.none()),
                    "output_tokens": st.one_of(st.integers(-5, 50), st.text(max_size=6), st.booleans(), st.none()),
                }),
            ),
        },
    ).map(json.dumps),
)


@settings(deadline=None, max_examples=60)
@given(lines=st.lists(_SAFE_PARTIAL_EVENT, min_size=1, max_size=25))
def test_gg37_watch_crash_freedom_on_arbitrary_text_and_non_dict_json(lines):
    """GG-37 (010562be0cd, uncommitted): Watch.feed handles invalid JSON, non-dict top-level/nested fields, and bad token types without raising."""
    watch = role_session.Watch(loop_limit=6, max_tokens=100)
    for line in lines:
        watch.feed(line)
    assert all(v >= 0 for v in watch.usage.values())


@settings(deadline=None, max_examples=50)
@given(
    loop_limit=st.integers(4, 16),
    period=st.sampled_from([1, 2, 3]),
    prefix_len=st.integers(0, 6),
    kind=st.sampled_from(["command_execution", "mcp_tool_call"]),
)
def test_gg37_watch_period_1_2_3_loop_detection_and_history_bound(loop_limit, period, prefix_len, kind):
    """GG-37 (010562be0cd, uncommitted): Watch detects period-1/2/3 tool-call loops, ignores distinct calls, and bounds history."""
    def emit(tag: str) -> str:
        item = (
            {"type": "command_execution", "command": f"cmd-{tag}"}
            if kind == "command_execution"
            else {"type": "mcp_tool_call", "server": "srv", "tool": f"tool-{tag}", "arguments": {"k": tag}}
        )
        return json.dumps({"type": "item.started", "item": item})

    max_hist = max(32, loop_limit * 4)

    # 1. All-distinct sequence never triggers loop and always respects history cap
    distinct_watch = role_session.Watch(loop_limit)
    for i in range(max_hist + 10):
        distinct_watch.feed(emit(f"unique-{i}"))
        assert distinct_watch.loop is None
        assert len(distinct_watch.history) <= max_hist

    # 2. Repeating period-1, 2, or 3 cycle triggers at exact threshold
    watch = role_session.Watch(loop_limit)
    for i in range(prefix_len):
        watch.feed(emit(f"pre-{i}"))
    assert watch.loop is None

    if period == 1:
        for step in range(loop_limit):
            assert watch.loop is None
            watch.feed(emit("repeat-a"))
            assert len(watch.history) <= max_hist
        assert watch.loop is not None
        assert watch.loop["repeats"] == loop_limit
    else:
        min_cycles = max(3, loop_limit // 2)
        unit = [f"cyc-{j}" for j in range(period)]
        total_steps = period * min_cycles
        for step in range(total_steps):
            assert watch.loop is None
            watch.feed(emit(unit[step % period]))
            assert len(watch.history) <= max_hist
        assert watch.loop is not None
        assert watch.loop["period"] == period
        assert watch.loop["repeats"] == min_cycles


@settings(deadline=None, max_examples=50)
@given(
    events=st.lists(
        st.tuples(
            st.sampled_from(["top", "response", "item"]),
            st.booleans(),  # use prompt/completion aliases
            st.booleans(),  # use nested input_tokens_details.cached_tokens
            st.integers(-20, 400),
            st.integers(-20, 400),
            st.integers(-20, 400),
            st.one_of(st.none(), st.integers(-20, 900)),
        ),
        min_size=1,
        max_size=20,
    ),
    max_tokens=st.one_of(st.just(0), st.integers(1, 2500)),
)
def test_gg37_watch_token_monotonicity_and_circuit_breaker(events, max_tokens):
    """GG-37 (uncommitted): Watch token accounting is monotonic/non-negative across API shapes and latches token_budget_exceeded."""
    watch = role_session.Watch(loop_limit=12, max_tokens=max_tokens)
    prev = dict(watch.usage)
    latched_snapshot = None

    for placement, alt_names, nested_cached, in_v, out_v, cached_v, tot_v in events:
        usage: dict[str, object] = {}
        usage["prompt_tokens" if alt_names else "input_tokens"] = in_v
        usage["completion_tokens" if alt_names else "output_tokens"] = out_v
        if nested_cached:
            usage["input_tokens_details"] = {"cached_tokens": cached_v}
        else:
            usage["cached_input_tokens"] = cached_v
        if tot_v is not None:
            usage["total_tokens"] = tot_v

        if placement == "top":
            ev: dict[str, object] = {"type": "turn.completed", "usage": usage}
        elif placement == "response":
            ev = {"type": "response.completed", "response": {"usage": usage}}
        else:
            ev = {"type": "item.completed", "item": {"type": "agent_message", "usage": usage}}

        watch.feed(json.dumps(ev))
        for k in ("input_tokens", "cached_input_tokens", "output_tokens", "total_tokens"):
            assert watch.usage[k] >= 0
            assert watch.usage[k] >= prev[k]
        prev = dict(watch.usage)

        if max_tokens == 0:
            assert watch.token_budget_exceeded is None
        elif watch.usage["total_tokens"] >= max_tokens:
            assert watch.token_budget_exceeded is not None
            if latched_snapshot is None:
                latched_snapshot = dict(watch.token_budget_exceeded)
                assert latched_snapshot == {"used": watch.usage["total_tokens"], "limit": max_tokens}
            else:
                assert watch.token_budget_exceeded == latched_snapshot
        else:
            assert watch.token_budget_exceeded is None


@settings(deadline=None, max_examples=20)
@given(
    fname=_slug_st(min_size=2, max_size=10),
    file_states=st.dictionaries(
        st.sampled_from(["REPORT.md", "record.json", "facts.json", "review.json"]),
        st.sampled_from(["absent", "empty", "whitespace", "nonempty"]),
        min_size=1,
        max_size=4,
    ),
    role=st.sampled_from(["auditor1", "factcheck", "reviewer"]),
    single_draft=st.booleans(),
)
def test_gg37_nofollow_rejects_symlinks_and_fifos_and_role_defaults(fname, file_states, role, single_draft):
    """GG-37 (2f974348824, 7438bc4eecc, 461f1d3cc77): nofollow blocks symlinks/FIFOs, missing checks content, and main applies role/single_draft defaults."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td).resolve()
        target = root / "real.txt"
        target.write_text("ok", encoding="utf-8")
        sym = root / f"{fname}_sym"
        sym.symlink_to(target)
        fifo = root / f"{fname}_fifo"
        os.mkfifo(fifo)

        with pytest.raises(OSError):
            open(sym, "a", opener=role_session.nofollow)
        with pytest.raises(OSError):
            open(fifo, "a", opener=role_session.nofollow)

        # Verify missing() on generated file states
        out = root / "out"
        out.mkdir()
        expected_missing = []
        for name, state in file_states.items():
            if state == "empty":
                (out / name).write_text("", encoding="utf-8")
                expected_missing.append(name)
            elif state == "whitespace":
                (out / name).write_text("   \n\t ", encoding="utf-8")
                expected_missing.append(name)
            elif state == "nonempty":
                (out / name).write_text("content\n", encoding="utf-8")
            else:
                expected_missing.append(name)
        assert role_session.missing(out, list(file_states.keys())) == expected_missing

        # Verify role_session.main defaults for factcheck, reviewer, and single_draft without invoking bwrap/sleep
        case = root / "case"
        (case / "inputs").mkdir(parents=True)
        for d in ("auditor1", "auditor2", "factcheck", "adjudicator", "reviewer"):
            (case / d).mkdir()
            (case / "scratch" / d).mkdir(parents=True)
        (case / "case.json").write_text(
            json.dumps({"focused": True, "single_draft": single_draft, "lanes": ["auditor1", "auditor2"]}),
            encoding="utf-8",
        )
        if role == "reviewer":
            (case / "route.json").write_text(json.dumps({"path": "direct"}), encoding="utf-8")
            (case / "SEAL.json").write_text(json.dumps({"auditor1": {}, "factcheck": {}}), encoding="utf-8")

        captured_checkpoint = []

        def fake_run(argv, prompt, events, log, watch, deadline, stop, checkpoint=None):
            if checkpoint:
                captured_checkpoint.append(checkpoint[1]())
            return 0, ""

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(sys, "stdin", io.StringIO("prompt"))
            mp.setattr(role_sandbox, "gateway_config", lambda rt: None)
            mp.setattr(role_sandbox, "command", lambda rt, sc, o, ex: ["echo"])
            mp.setattr(role_session, "run", fake_run)
            with io.StringIO() as buf:
                mp.setattr(sys, "stdout", buf)
                code = role_session.main([
                    "--model", "test-model",
                    "--scratch", str(case / "scratch" / role),
                    "--out", str(case / role),
                    "--codex", sys.executable,
                ])
                status = json.loads(buf.getvalue())

        assert code == 0
        if role == "factcheck":
            assert status["missing"] == ["facts.json"]
            assert captured_checkpoint == [["facts.json"]]
        elif role == "reviewer":
            assert status["missing"] == ["review.json"]
            assert captured_checkpoint == [["review.json"]]
        else:
            assert status["missing"] == ["REPORT.md", "record.json"]
            expected_ckpt = ["submission.json"] if single_draft else ["REPORT.md", "record.json"]
            assert captured_checkpoint == [expected_ckpt]
