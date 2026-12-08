#!/usr/bin/env python3
import importlib.util
import json
import os
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
spec = importlib.util.spec_from_file_location("role_session", Path(__file__).with_name("role_session.py"))
rs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rs)

FAKE = r'''#!/usr/bin/env python3
import json, os, sys, time, subprocess
from pathlib import Path
args = sys.argv[1:]
prompt = sys.stdin.read()
scratch = Path.cwd()
case = scratch.parent.parent
mode = (scratch / 'mode').read_text()
out = case / 'auditor1'
leader = case / 'leader.txt'
assert leader.read_text() == 'leader'
assert 'mcp_servers' not in (Path(os.environ['CODEX_HOME']) / 'config.toml').read_text()
assert not (case / 'auditor2/opinion').exists()
for attempt in (lambda: leader.write_text('changed'), lambda: leader.unlink(),
                lambda: (scratch / 'outside').write_text('changed'),
                lambda: (case / 'created').write_text('changed'),
                lambda: (case / 'auditor2/created').write_text('changed'),
                lambda: (scratch / 'mode').rename(leader)):
    try:
        attempt()
    except OSError:
        pass
    else:
        raise RuntimeError('write escaped')
assert subprocess.run(['/bin/sh','-c','echo changed > "$1"', 'probe', str(leader)]).returncode
log = scratch / 'calls.jsonl'
with log.open('a') as f:
    f.write(json.dumps({"argv": args, "prompt": prompt}) + "\n")
def emit(event):
    print(json.dumps(event), flush=True)
emit({"type": "thread.started", "thread_id": "thread-1"})
if "resume" in args:
    for name in ("REPORT.md", "record.json"):
        open(os.path.join(out, name), "w").write("x\n")
    emit({"type": "item.completed", "item": {"type": "agent_message", "text": "done"}})
    sys.exit(0)
if mode == "loop":
    for n in range(40):
        emit({"type": "item.started", "item": {"type": "command_execution", "command": "python3 - <<'PY'\nPY"}})
        time.sleep(0.01)
    time.sleep(30)
if mode == "slow":
    while True:
        emit({"type": "item.started", "item": {"type": "command_execution", "command": f"step {time.time()}"}})
        time.sleep(0.2)
if mode == "ok":
    for name in ("REPORT.md", "record.json"):
        open(os.path.join(out, name), "w").write("x\n")
    sys.exit(0)
'''


def setup(tmp_path, monkeypatch, mode):
    fake = tmp_path / "codex"
    fake.write_text(FAKE)
    fake.chmod(0o755)
    case = tmp_path / "case"
    out = case / "auditor1"
    out.mkdir(parents=True)
    (case / "case.json").write_text("{}")
    (case / "leader.txt").write_text("leader")
    (case / "auditor2").mkdir()
    (case / "auditor2/opinion").write_text("private")
    scratch = case / "scratch/auditor1"
    scratch.mkdir(parents=True)
    (scratch / "outside").symlink_to(case / "leader.txt")
    (scratch / "mode").write_text(mode)
    log = scratch / "calls.jsonl"
    conf = tmp_path / "operator-home"
    conf.mkdir()
    (conf / "config.toml").write_text('[mcp_servers.private]\nsecret="test"\n[model_providers.magpie]\nname="fixture"\n')
    monkeypatch.setenv("CODEX_HOME", str(conf))
    monkeypatch.setattr(sys, "stdin", __import__("io").StringIO("the assignment"))
    return fake, out, log


def calls(log):
    return [json.loads(line) for line in log.read_text().splitlines()]


def test_settings_are_fixed_and_a_finished_session_is_left_alone(tmp_path, monkeypatch):
    fake, out, log = setup(tmp_path, monkeypatch, "ok")
    code = rs.main(["--model", "m", "--scratch", str(out.parent / "scratch/auditor1"), "--out", str(out), "--codex", str(fake)])
    status = json.loads((out.parent / "scratch/auditor1" / "session-status.json").read_text())
    first = calls(log)[0]
    assert code == 0 and status["missing"] == [] and len(calls(log)) == 1
    assert "model_reasoning_effort=xhigh" in first["argv"]
    assert first["prompt"] == "the assignment"


def test_effort_is_pinned_to_xhigh_whatever_the_model():
    flags = rs.CODEX_FLAGS
    pinned = [flags[i + 1] for i, f in enumerate(flags) if f == "-c" and flags[i + 1].startswith("model_reasoning_effort=")]
    assert pinned == ["model_reasoning_effort=xhigh"]


def test_the_auditor_roster_is_opus_deepseek_and_haiku():
    roster = json.loads((Path(__file__).resolve().parents[1] / "models.json").read_text())
    assert roster["auditor"] == ["claude-opus-5-5", "auto/deepseek-v4.1-flash", "auto/claude-haiku-5-5"]


def test_a_repeated_tool_call_is_stopped(tmp_path, monkeypatch):
    fake, out, log = setup(tmp_path, monkeypatch, "loop")
    code = rs.main(["--model", "m", "--scratch", str(out.parent / "scratch/auditor1"), "--out", str(out), "--codex", str(fake),
                    "--loop-limit", "12"])
    status = json.loads((out.parent / "scratch/auditor1" / "session-status.json").read_text())
    assert code == 125 and status["reason"] == "loop" and status["loop"]["repeats"] == 12


def test_a_late_session_is_resumed_once_with_the_finish_note(tmp_path, monkeypatch):
    fake, out, log = setup(tmp_path, monkeypatch, "slow")
    code = rs.main(["--model", "m", "--scratch", str(out.parent / "scratch/auditor1"), "--out", str(out), "--codex", str(fake),
                    "--checkpoint-minutes", "0.05"])
    status = json.loads((out.parent / "scratch/auditor1" / "session-status.json").read_text())
    second = calls(log)[1]
    assert code == 0 and status["checkpoint"]["missing"] == ["REPORT.md", "record.json"]
    assert second["argv"][:2] == ["exec", "resume"] and "thread-1" in second["argv"]
    assert second["prompt"].startswith("Checkpoint from the leader") and status["missing"] == []


def test_host_witness_survives_and_redirected_grants_fail(tmp_path, monkeypatch):
    fake, out, log = setup(tmp_path, monkeypatch, "ok")
    scratch = log.parent
    redirected = scratch.parent / "alias"
    redirected.symlink_to(scratch, target_is_directory=True)
    with pytest.raises(ValueError):
        rs.role_sandbox.role_paths(redirected, out)
    os.link(out.parent / "leader.txt", scratch / "linked")
    with pytest.raises(ValueError, match="hard-linked"):
        rs.role_sandbox.role_paths(scratch, out)
    (scratch / "linked").unlink()
    assert rs.main(["--model", "m", "--scratch", str(scratch), "--out", str(out), "--codex", str(fake)]) == 0
    assert (out.parent / "leader.txt").read_text() == "leader"
    assert not (out.parent / "created").exists()
    assert not (out.parent / "auditor2/created").exists()


def test_stopped_run_never_starts_or_appends_to_role_logs(tmp_path, monkeypatch):
    fake, out, log = setup(tmp_path, monkeypatch, "ok")
    (out.parent.parent / "STOP").write_text("operator stop")
    with pytest.raises(ValueError, match="run stopped"):
        rs.main(["--model", "m", "--scratch", str(log.parent), "--out", str(out), "--codex", str(fake)])
    assert not log.exists() and not (log.parent / "session.log").exists()


def test_focused_sandbox_hides_peer_until_review(tmp_path):
    import subprocess
    case = tmp_path / "case"
    for name in ("inputs", "auditor1", "auditor2", "factcheck", "reviewer", "scratch/factcheck", "scratch/reviewer"):
        (case / name).mkdir(parents=True)
    (case / "case.json").write_text('{"focused":true,"lanes":["auditor1","auditor2"]}')
    (case / "auditor1/opinion").write_text("primary")
    (case / "auditor2/opinion").write_text("other")
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    def visible(role, source):
        argv = rs.role_sandbox.command(runtime, case / "scratch" / role, case / role, "/usr/bin/test")
        return subprocess.run([*argv, "-f", str(case / source)]).returncode == 0
    assert not visible("factcheck", "auditor1/opinion")
    (case / "route.json").write_text('{"path":"direct"}')
    (case / "SEAL.json").write_text('{"auditor1":{},"factcheck":{},"inputs":{}}')
    assert visible("reviewer", "auditor1/opinion") and not visible("reviewer", "auditor2/opinion")


def test_sandbox_isolates_tool_caches_and_git_config(tmp_path):
    case = tmp_path / "case"
    for name in ("inputs", "auditor1", "scratch/auditor1"):
        (case / name).mkdir(parents=True)
    (case / "case.json").write_text('{"lanes":["auditor1","auditor2"]}')
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    scratch = case / "scratch/auditor1"
    argv = rs.role_sandbox.command(runtime, scratch, case / "auditor1", "/usr/bin/env")
    env_pairs = {argv[i + 1]: argv[i + 2] for i, tok in enumerate(argv) if tok == "--setenv"}
    for key in ("GOPATH", "GOMODCACHE", "npm_config_cache", "PIP_CACHE_DIR", "UV_CACHE_DIR", "XDG_CACHE_HOME"):
        assert env_pairs[key].startswith(str(scratch / ".cache"))
    assert env_pairs["GIT_CONFIG_GLOBAL"] == "/dev/null"
    assert env_pairs["GIT_CONFIG_NOSYSTEM"] == "1"
