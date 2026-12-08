#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
import threading
import time

import role_sandbox

LOOP_LIMIT = 12
CHECKPOINT_MINUTES = 30
TIMEOUT_SECONDS = 4500
CODEX_FLAGS = [
    "-c", "model_provider=magpie",
    "-c", "sandbox_mode=workspace-write",
    "-c", "approval_policy=never",
    "-c", "features.memories=false",
    "-c", "model_auto_compact_token_limit=500000",
    "-c", "model_reasoning_effort=xhigh",
    "--disable", "multi_agent",
    "--disable", "goals",
    "--disable", "image_generation",
    "--skip-git-repo-check",
]
CHECKPOINT_NOTE = (
    "Checkpoint from the leader: {minutes} minutes have passed and {missing} is not written yet. "
    "Finish in the delivery format specified in your assignment, using your retained receipts. "
    "Record unfinished questions and run the checks required for your role."
)


class Watch:
    def __init__(self, loop_limit: int, max_tokens: int = 0):
        raw_limit = int(loop_limit)
        self.loop_limit = max(2, raw_limit) if raw_limit > 0 else 0
        self.max_tokens = max(0, int(max_tokens))
        self.last = None
        self.repeats = 0
        self.history: list[str] = []
        self.thread = None
        self.loop = None
        self.usage: dict[str, int] = {
            "input_tokens": 0,
            "cached_input_tokens": 0,
            "output_tokens": 0,
            "total_tokens": 0,
        }
        self.token_budget_exceeded: dict[str, int] | None = None

    @staticmethod
    def _as_int(value) -> int:
        if isinstance(value, bool) or value is None:
            return 0
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    def _record_usage(self, event: dict) -> None:
        resp = event.get("response")
        item = event.get("item")
        usage = (
            event.get("usage")
            or (resp.get("usage") if isinstance(resp, dict) else None)
            or (item.get("usage") if isinstance(item, dict) else None)
        )
        if not isinstance(usage, dict):
            return
        in_tok = self._as_int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0)
        details = usage.get("input_tokens_details")
        cached_tok = self._as_int(
            usage.get("cached_input_tokens")
            or (details.get("cached_tokens") if isinstance(details, dict) else 0)
            or 0
        )
        out_tok = self._as_int(usage.get("output_tokens") or usage.get("completion_tokens") or 0)
        tot_tok = self._as_int(usage.get("total_tokens") or (in_tok + out_tok))
        if in_tok <= 0 and out_tok <= 0 and tot_tok <= 0:
            return
        self.usage["input_tokens"] += max(0, in_tok)
        self.usage["cached_input_tokens"] += max(0, cached_tok)
        self.usage["output_tokens"] += max(0, out_tok)
        self.usage["total_tokens"] += max(0, tot_tok)
        if self.max_tokens > 0 and self.usage["total_tokens"] >= self.max_tokens and self.token_budget_exceeded is None:
            self.token_budget_exceeded = {"used": self.usage["total_tokens"], "limit": self.max_tokens}

    def feed(self, line: str) -> None:
        try:
            event = json.loads(line)
        except ValueError:
            return
        if not isinstance(event, dict):
            return
        if event.get("type") == "thread.started":
            self.thread = event.get("thread_id")
        self._record_usage(event)
        item = event.get("item")
        if not isinstance(item, dict) or event.get("type") != "item.started" or item.get("type") not in ("command_execution", "mcp_tool_call"):
            return
        key = json.dumps([item.get("type"), item.get("command"), item.get("server"), item.get("tool"),
                          item.get("arguments")], sort_keys=True)
        self.repeats = self.repeats + 1 if key == self.last else 1
        self.last = key
        self.history.append(key)
        max_hist = max(32, self.loop_limit * 4)
        if len(self.history) > max_hist:
            self.history = self.history[-max_hist:]
        if self.loop_limit > 0 and self.repeats >= self.loop_limit and self.loop is None:
            self.loop = {"repeats": self.repeats, "call": item.get("command") or item.get("tool")}
            return
        # Detect short alternating cycles (period 2 or 3, e.g., A-B-A-B-...) repeating loop_limit // 2 full times.
        if self.loop is None and self.loop_limit >= 4:
            min_cycles = max(3, self.loop_limit // 2)
            for period in (2, 3):
                span = period * min_cycles
                if len(self.history) >= span:
                    tail = self.history[-span:]
                    unit = tail[:period]
                    if len(set(unit)) > 1 and all(tail[i] == unit[i % period] for i in range(span)):
                        self.loop = {
                            "repeats": min_cycles,
                            "period": period,
                            "call": item.get("command") or item.get("tool"),
                        }
                        return


def missing(out: Path, required: list[str]) -> list[str]:
    return [name for name in required if not (out / name).is_file() or not (out / name).read_text().strip()]


def nofollow(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)


def run(argv, prompt, events, log, watch, deadline, stop, checkpoint=None):
    with open(events, "a", opener=nofollow) as sink:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
                                text=True, start_new_session=True)
        proc.stdin.write(prompt)
        proc.stdin.close()
        reason = ""

        def guard():
            nonlocal reason
            while proc.poll() is None:
                now = time.time()
                if stop.exists():
                    reason = "stopped"
                elif now > deadline:
                    reason = "timeout"
                elif watch.loop:
                    reason = "loop"
                elif watch.token_budget_exceeded:
                    reason = "token_budget"
                elif checkpoint and now > checkpoint[0] and checkpoint[1]():
                    reason = "checkpoint"
                if reason:
                    os.killpg(proc.pid, signal.SIGTERM)
                    return
                time.sleep(2)
        threading.Thread(target=guard, daemon=True).start()
        for line in proc.stdout:
            sink.write(line)
            sink.flush()
            watch.feed(line)
        code = proc.wait()
    if stop.exists():
        return 1, "stopped"
    return {"timeout": 124, "loop": 125, "checkpoint": 126, "token_budget": 127, "stopped": 1}.get(reason, code), reason


def main(args_list=None) -> int:
    parser = argparse.ArgumentParser(description="Run one radar role as a Codex session with fixed settings, a loop watchdog and a checkpoint")
    parser.add_argument("--model", required=True)
    parser.add_argument("--scratch", required=True, type=Path, help="the role's scratch directory")
    parser.add_argument("--out", required=True, type=Path, help="the role's output directory, checked at the checkpoint")
    parser.add_argument("--require", nargs="*", default=["REPORT.md", "record.json"])
    parser.add_argument("--checkpoint-minutes", type=float, default=CHECKPOINT_MINUTES)
    parser.add_argument("--timeout", type=float, default=TIMEOUT_SECONDS)
    parser.add_argument("--loop-limit", type=int, default=LOOP_LIMIT)
    parser.add_argument("--max-tokens", type=int, default=0, help="optional hard total-token circuit breaker (0 disables)")
    parser.add_argument("--codex", default="codex")
    args = parser.parse_args(args_list)
    prompt = sys.stdin.read()
    args.scratch, args.out = role_sandbox.role_paths(args.scratch, args.out)
    if args.out.name == "factcheck" and args.require == ["REPORT.md", "record.json"]:
        args.require = ["facts.json"]
    if args.out.name == "reviewer" and args.require == ["REPORT.md", "record.json"]:
        args.require = ["review.json"]
    events, reply = args.scratch / "events.jsonl", args.scratch / "reply.md"
    start = time.time()
    deadline = start + args.timeout
    status = {"model": args.model, "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start))}
    watch = Watch(args.loop_limit, max_tokens=args.max_tokens)
    case = args.out.parent
    stop = case.parent / "STOP"
    draft_checkpoint = (args.require == ["REPORT.md", "record.json"]
                        and json.loads((case / "case.json").read_text()).get("single_draft"))

    def checkpoint_missing():
        return missing(args.scratch, ["submission.json"]) if draft_checkpoint else missing(args.out, args.require)

    tail = ["-c", "sandbox_workspace_write.writable_roots=" + json.dumps([str(args.out)]),
            "-m", args.model, "--json", "--output-last-message", str(reply)]
    with TemporaryDirectory(prefix="radar-runtime-") as temp:
        runtime = Path(temp)
        role_sandbox.gateway_config(runtime)

        def launch(*cmd):
            return [*role_sandbox.command(runtime, args.scratch, args.out, args.codex), *cmd]

        first = launch("exec", *CODEX_FLAGS, *tail, "-")
        with open(args.scratch / "session.log", "a", opener=nofollow) as log:
            checkpoint = (start + args.checkpoint_minutes * 60, checkpoint_missing)
            code, reason = run(first, prompt, events, log, watch,
                               deadline, stop, checkpoint)
            if reason == "checkpoint" and watch.thread:
                gone = checkpoint_missing()
                status["checkpoint"] = {"minutes": args.checkpoint_minutes, "missing": gone}
                note = CHECKPOINT_NOTE.format(minutes=int(args.checkpoint_minutes), missing=", ".join(gone))
                code, reason = run(launch("exec", "resume", *CODEX_FLAGS, *tail, watch.thread, "-"),
                                   note, events, log, watch, deadline, stop)
    status.update(exit=code, reason=reason or None, loop=watch.loop, token_budget=watch.token_budget_exceeded,
                  usage=watch.usage, thread=watch.thread,
                  minutes=round((time.time() - start) / 60, 1), missing=missing(args.out, args.require))
    with NamedTemporaryFile(mode="w", dir=args.scratch, delete=False) as output:
        output.write(json.dumps(status, indent=1) + "\n")
    Path(output.name).replace(args.scratch / "session-status.json")
    print(json.dumps(status))
    return code


if __name__ == "__main__":
    sys.exit(main())
