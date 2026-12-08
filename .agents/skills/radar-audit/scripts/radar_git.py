#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import bisect
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import fnmatch
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import threading
from urllib.parse import quote
from urllib.request import Request, urlopen
import zipfile

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import advisory_lifecycle
import ai_markers

SCHEMA = "radar-git/v1"
ENV = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0",
       "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"}
SHA40 = re.compile(r"^[0-9a-f]{40}$")
LEADS = ai_markers.GENERIC_LEAD_RE
TRAILER = re.compile(r"^([A-Za-z][A-Za-z0-9-]*):\s*(.+)$")
PRERELEASE = re.compile(
    r"(?i)(?:alpha|beta|preview|canary|nightly|snapshot|[-.]rc|[-.]pre|[-.]dev|\d(?:a|b|rc)\d+$)")
MAX_MEMBER = 20 * 1024 * 1024
FETCH = None


class ToolError(Exception):
    pass


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def git(repo, *args, input=None, check=True):
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, env=ENV,
                          input=input.encode() if isinstance(input, str) else input)
    if check and proc.returncode:
        raise ToolError(f"git {' '.join(args[:2])}: {proc.stderr.decode(errors='replace').strip()[:500]}")
    return proc.stdout.decode("utf-8", errors="replace")


def resolve(repo, names):
    result = []
    for start in range(0, len(names), 200000):
        chunk = names[start:start + 200000]
        out = git(repo, "cat-file", "--batch-check=%(objectname)", input="\n".join(chunk) + "\n").splitlines()
        result += [None if line.endswith((" missing", " ambiguous")) else line.strip() for line in out]
    return result


LOCAL = {}
FETCH_MISSING = False
SHARED_CLONES = "/.ai-slop/state/repos/"


def is_partial_clone(repo):
    key = str(Path(repo).resolve())
    if FETCH_MISSING:
        return False
    if key in LOCAL:
        return LOCAL[key] is not None
    return bool(
        git(repo, "config", "--get", "extensions.partialclone", check=False).strip()
        or "true" in git(repo, "config", "--get-regexp", r"^remote\..*\.promisor$", check=False)
    )


def local_objects(repo):
    key = str(Path(repo).resolve())
    if FETCH_MISSING:
        return None
    if key not in LOCAL:
        partial = (git(repo, "config", "--get", "extensions.partialclone", check=False).strip()
                   or "true" in git(repo, "config", "--get-regexp", r"^remote\..*\.promisor$", check=False))
        LOCAL[key] = set(git(repo, "cat-file", "--batch-all-objects", "--unordered",
                             "--batch-check=%(objectname)").split()) if partial else None
    return LOCAL[key]


def allow_fetch(repo):
    global FETCH_MISSING
    if SHARED_CLONES in str(Path(repo or ".").resolve()) + "/":
        raise ToolError("--fetch-missing is only for your own scratch clone, not the shared product clones")
    FETCH_MISSING = True
    ENV["GIT_NO_LAZY_FETCH"] = "0"


def _batch_read_chunk(repo, chunk):
    proc = subprocess.run(["git", "-C", str(repo), "cat-file", "--batch"], capture_output=True, env=ENV,
                          input=("\n".join(chunk) + "\n").encode())
    if proc.returncode:
        return None
    data = proc.stdout
    out = {}
    pos = 0
    for oid in chunk:
        end = data.index(b"\n", pos)
        parts = data[pos:end].decode().split()
        pos = end + 1
        if len(parts) != 3:
            out[oid] = None
            continue
        size = int(parts[2])
        out[oid] = data[pos:pos + size]
        pos += size + 1
    return out


def read_objects(repo, oids):
    """Read raw git objects without triggering lazy fetches on partial clones.

    Optimistically reads via `cat-file --batch` (with `GIT_NO_LAZY_FETCH=1`) first so partial
    clones with millions of objects avoid enumerating `--batch-all-objects` when requested
    commits/trees are already local (~100x faster). Falls back to `local_objects` only if a
    chunk encounters a missing promisor object.
    """
    unique = list(dict.fromkeys(oids))
    if not unique:
        return {}
    key = str(Path(repo).resolve())
    present = None if FETCH_MISSING else LOCAL.get(key)
    found = {}
    if present is not None:
        todo = []
        for oid in unique:
            if oid in present:
                todo.append(oid)
            else:
                found[oid] = None
    else:
        todo = unique
    for start in range(0, len(todo), 5000):
        chunk = todo[start:start + 5000]
        batch = _batch_read_chunk(repo, chunk)
        if batch is not None:
            found.update(batch)
            continue
        # At least one object in chunk is a missing promisor object; build local_objects index and filter.
        present = local_objects(repo)
        if present is None:
            for oid in chunk:
                found[oid] = None
            continue
        local_chunk = [oid for oid in chunk if oid in present]
        for oid in chunk:
            if oid not in present:
                found[oid] = None
        if local_chunk:
            retry = _batch_read_chunk(repo, local_chunk)
            if retry is not None:
                found.update(retry)
            else:
                for oid in local_chunk:
                    found[oid] = None
    return found


def tree_entry(raw, name):
    pos = 0
    while pos < len(raw):
        space = raw.index(b" ", pos)
        nul = raw.index(b"\0", space)
        if raw[space + 1:nul] == name and raw[pos:space] not in (b"40000", b"160000"):
            return raw[nul + 1:nul + 21].hex()
        pos = nul + 21
    return None


def blob_at(repo, revs, path):
    if not revs:
        return []
    unique_revs = list(dict.fromkeys(revs))
    directory, _, name = path.strip("/").rpartition("/")
    names = [f"{r}:{directory}" if directory else f"{r}^{{tree}}" for r in unique_revs]
    trees = []
    for start in range(0, len(names), 200000):
        out = git(repo, "cat-file", "--batch-check=%(objectname) %(objecttype)",
                  input="\n".join(names[start:start + 200000]) + "\n").splitlines()
        trees += [line.split()[0] if line.endswith(" tree") else None for line in out]
    raws = read_objects(repo, [t for t in set(trees) if t])
    name_bytes = name.encode()
    entries = {t: None if raw is None else tree_entry(raw, name_bytes) for t, raw in raws.items()}
    by_rev = {r: (entries.get(t) if t else None) for r, t in zip(unique_revs, trees)}
    return [by_rev[r] for r in revs]


def blobs_at_many(repo, revs, paths):
    """Resolve multiple paths across revs in a single batched cat-file round-trip (partial-clone safe)."""
    if not revs or not paths:
        return {r: [None] * len(paths) for r in revs}
    unique_revs = list(dict.fromkeys(r for r in revs if r))
    parsed = [p.strip("/").rpartition("/") for p in paths]
    unique_dirs = list(dict.fromkeys(d for d, _, _ in parsed))
    dir_queries = []
    query_keys = []
    for r in unique_revs:
        for d in unique_dirs:
            query_keys.append((r, d))
            dir_queries.append(f"{r}:{d}" if d else f"{r}^{{tree}}")
    trees = []
    for start in range(0, len(dir_queries), 200000):
        out = git(repo, "cat-file", "--batch-check=%(objectname) %(objecttype)",
                  input="\n".join(dir_queries[start:start + 200000]) + "\n").splitlines()
        trees += [line.split()[0] if line.endswith(" tree") else None for line in out]
    rev_dir_tree = dict(zip(query_keys, trees))
    raws = read_objects(repo, [t for t in set(trees) if t])
    entry_cache = {}
    out_map = {}
    for r in unique_revs:
        row = []
        for d, _, name in parsed:
            t = rev_dir_tree.get((r, d))
            if not t:
                row.append(None)
                continue
            ck = (t, name)
            if ck not in entry_cache:
                raw = raws.get(t)
                entry_cache[ck] = None if raw is None else tree_entry(raw, name.encode())
            row.append(entry_cache[ck])
        out_map[r] = row
    return out_map


def is_ancestor(repo, older, newer):
    proc = subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", older, newer],
                          capture_output=True, env=ENV)
    if proc.returncode not in (0, 1):
        raise ToolError(f"merge-base {older} {newer}: {proc.stderr.decode(errors='replace').strip()[:300]}")
    return proc.returncode == 0


def commit_sha(repo, ref):
    oid = resolve(repo, [f"{ref}^{{commit}}"])[0]
    if not oid:
        raise ToolError(f"{ref} is not a commit in {repo}")
    return oid


def repo_state(repo):
    refs = git(repo, "for-each-ref", "--format=%(refname)").split()
    groups = Counter("/".join(r.split("/")[:3 if r.startswith("refs/remotes/") else 2]) for r in refs)
    objects = {}
    for line in git(repo, "count-objects", "-v").splitlines():
        key, _, value = line.partition(": ")
        objects[key] = int(value) if value.isdigit() else value
    return {"path": str(Path(repo).resolve()),
            "is_shallow": git(repo, "rev-parse", "--is-shallow-repository").strip() == "true",
            "partial_filter": git(repo, "config", "--get-all", "remote.origin.partialclonefilter",
                                  check=False).strip() or None,
            "head": git(repo, "rev-parse", "HEAD", check=False).strip() or None,
            "refs": dict(sorted(groups.items())), "objects": objects}


def identity(value):
    match = re.match(r"^(.*) <(.*)> (\d+) ([+-]\d{4})$", value or "")
    if not match:
        return {"raw": value}
    name, email, epoch, tz = match.groups()
    offset = (1 if tz[0] == "+" else -1) * (int(tz[1:3]) * 60 + int(tz[3:]))
    when = datetime.fromtimestamp(int(epoch), timezone(timedelta(minutes=offset)))
    return {"name": name, "email": email, "date": when.isoformat()}


def leads(where, text):
    return [{"where": where, "line": line.strip()} for line in text.splitlines() if LEADS.search(line)]


def describe(sha, raw):
    if raw is None:
        return {"sha": sha, "missing": True}
    text = raw.decode("utf-8", errors="replace")
    head, _, message = text.partition("\n\n")
    fields = {"parents": []}
    for line in head.split("\n"):
        key, _, value = line.partition(" ")
        if key == "parent":
            fields["parents"].append(value)
        elif key in ("tree", "author", "committer"):
            fields[key] = value
    paragraphs = message.rstrip("\n").split("\n\n")
    last = paragraphs[-1].splitlines() if len(paragraphs) > 1 else []
    trailers = [{"key": m[1], "value": m[2]} for m in map(TRAILER.match, last) if m]
    trailers += [{"key": m[1], "value": m[2]} for line in message.splitlines()
                 if (m := TRAILER.match(line.strip())) and m[1].lower() == "co-authored-by"
                 and {"key": m[1], "value": m[2]} not in trailers]
    author, committer = identity(fields.get("author")), identity(fields.get("committer"))
    commit_date = (author or {}).get("date") or (committer or {}).get("date")
    marker_leads = ai_markers.scan_commit(
        author=fields.get("author", ""),
        committer=fields.get("committer", ""),
        message=message,
        commit_date=commit_date,
    )
    attributable_markers = [h for h in marker_leads if h.get("attributable")]
    identity_class = ai_markers.classify_author_identity(fields.get("author", ""), commit_date=commit_date)
    return {"sha": sha, "tree": fields.get("tree"), "parents": fields["parents"], "author": author,
            "committer": committer, "identity_class": identity_class["identity_class"],
            "subject": message.split("\n", 1)[0], "message": message,
            "trailers": trailers, "marker_leads": marker_leads,
            "attributable_markers": attributable_markers}


def commit_notes(repo, shas: list[str]) -> dict[str, list[dict]]:
    """Read and scan all local `refs/notes/*` (including Qwen Code's `refs/notes/ai-attribution`) for commits."""
    if not shas:
        return {}
    note_refs = [r for r in git(repo, "for-each-ref", "--format=%(refname)", "refs/notes", check=False).splitlines() if r.strip()]
    if not note_refs:
        return {}
    out: dict[str, list[dict]] = {}
    for ref in note_refs:
        for sha in shas:
            text = git(repo, "notes", f"--ref={ref}", "show", sha, check=False)
            if text and text.strip():
                out.setdefault(sha, []).append({"ref": ref, "text": text.strip()})
    return out


def decompose_merge_members(repo, merge_sha: str, paths: list[str] | None = None) -> list[dict]:
    """Decompose a multi-parent merge commit into its non-first-parent atomic branch member commits."""
    info = commits(repo, [merge_sha])[0]
    parents = info.get("parents") or []
    if len(parents) < 2:
        return []
    member_shas: list[str] = []
    seen: set[str] = set()
    first_parent = parents[0]
    for side_parent in parents[1:]:
        args = ["rev-list", "--reverse", "--no-merges", f"{first_parent}..{side_parent}"]
        if paths:
            args.extend(["--", *paths])
        found = git(repo, *args, check=False).split()
        for sha in found:
            if sha not in seen:
                seen.add(sha)
                member_shas.append(sha)
    return commits(repo, member_shas) if member_shas else []


class GitSession:
    """Persistent high-throughput Git session reusing `cat-file` pipes and repo-wide AI/tag indices.

    Eliminates per-call subprocess fork/exec overhead (~150x faster per object read) and indexes
    all AI-attributed commits across the entire repo once so `disclosure_convention` runs in <0.05ms
    per case (>1,000x faster across multi-case repos like openclaw, n8n, praisonai, linux).
    """

    def __init__(self, repo: Path | str):
        self.repo = Path(repo).resolve()
        self._check_proc: subprocess.Popen | None = None
        self._batch_proc: subprocess.Popen | None = None
        self._commit_cache: dict[str, dict] = {}
        self._resolve_cache: dict[str, str | None] = {}
        self._ai_index: tuple[list[float], list[dict]] | None = None
        self._policy_files: list[str] | None = None
        self._anti_attr_cache: dict[str, dict] = {}
        self._note_refs: list[str] | None = None

    def __enter__(self) -> "GitSession":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        for proc in (self._check_proc, self._batch_proc):
            if proc is not None:
                try:
                    if proc.stdin:
                        proc.stdin.close()
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    pass
        self._check_proc = None
        self._batch_proc = None

    def _ensure_check(self) -> subprocess.Popen:
        if self._check_proc is None or self._check_proc.poll() is not None:
            self._check_proc = subprocess.Popen(
                ["git", "-C", str(self.repo), "cat-file", "--batch-check=%(objectname) %(objecttype)"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV,
            )
        return self._check_proc

    def _ensure_batch(self) -> subprocess.Popen:
        if self._batch_proc is None or self._batch_proc.poll() is not None:
            self._batch_proc = subprocess.Popen(
                ["git", "-C", str(self.repo), "cat-file", "--batch"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV,
            )
        return self._batch_proc

    def resolve_commit(self, ref: str) -> str | None:
        key = f"{ref}^{{commit}}"
        if key in self._resolve_cache:
            return self._resolve_cache[key]
        proc = self._ensure_check()
        try:
            proc.stdin.write((key + "\n").encode("utf-8"))
            proc.stdin.flush()
            line = proc.stdout.readline().decode("utf-8", errors="replace").strip()
            parts = line.split()
            oid = parts[0] if len(parts) == 2 and parts[1] == "commit" else None
        except OSError:
            self._check_proc = None
            oid = resolve(self.repo, [key])[0]
        self._resolve_cache[key] = oid
        return oid

    def read_raw_object(self, oid: str) -> bytes | None:
        proc = self._ensure_batch()
        try:
            proc.stdin.write((oid + "\n").encode("utf-8"))
            proc.stdin.flush()
            header = proc.stdout.readline().decode("utf-8", errors="replace").strip()
            parts = header.split()
            if len(parts) != 3:
                return None
            size = int(parts[2])
            data = proc.stdout.read(size)
            proc.stdout.read(1)  # trailing newline
            return data
        except (OSError, ValueError):
            self._batch_proc = None
            return read_objects(self.repo, [oid]).get(oid)

    def commit_info(self, sha: str) -> dict:
        if sha in self._commit_cache:
            return self._commit_cache[sha]
        raw = self.read_raw_object(sha)
        info = describe(sha, raw)
        # Attach git notes markers if repo has refs/notes/*
        if self._note_refs is None:
            self._note_refs = [r for r in git(self.repo, "for-each-ref", "--format=%(refname)", "refs/notes", check=False).splitlines() if r.strip()]
        if self._note_refs:
            cdate = (info.get("author") or {}).get("date") or (info.get("committer") or {}).get("date")
            for ref in self._note_refs:
                ntext = git(self.repo, "notes", f"--ref={ref}", "show", sha, check=False)
                if ntext and ntext.strip():
                    nhits = ai_markers.scan_git_notes(ntext, commit_date=cdate)
                    if nhits:
                        info["marker_leads"] = [*info.get("marker_leads", []), *nhits]
                        info["attributable_markers"] = [*info.get("attributable_markers", []), *[h for h in nhits if h.get("attributable")]]
                        info.setdefault("git_notes", []).append({"ref": ref, "text": ntext.strip()})
        self._commit_cache[sha] = info
        return info

    def ai_commit_index(self) -> tuple[list[float], list[dict]]:
        """Build a repo-wide date-sorted index of all attributable AI commits in one streaming pass."""
        if self._ai_index is not None:
            return self._ai_index
        raw_log = subprocess.run(
            ["git", "-C", str(self.repo), "log", "--all", "--format=%H%x1f%an <%ae>%x1f%cn <%ce>%x1f%aI%x1f%B%x1e"],
            capture_output=True, env=ENV,
        ).stdout
        entries: list[tuple[float, dict]] = []
        for item in ai_markers.scan_git_log_raw(raw_log):
            attr = item.get("attributable_hits") or []
            if not attr:
                continue
            try:
                ts = datetime.fromisoformat(item["date"].replace("Z", "+00:00")).timestamp()
            except (ValueError, KeyError, AttributeError):
                continue
            entries.append((ts, {
                "sha": item["sha"],
                "date": item["date"],
                "tools": sorted({h["tool"] for h in attr}),
                "sample": attr[0]["line"][:160],
            }))
        entries.sort(key=lambda pair: pair[0])
        self._ai_index = ([p[0] for p in entries], [p[1] for p in entries])
        return self._ai_index

    def policy_files_at(self, ref: str = "HEAD") -> list[str]:
        cache = getattr(self, "_policy_files_by_ref", None)
        if cache is None:
            cache = {}
            self._policy_files_by_ref = cache
        key = ref or "HEAD"
        if key in cache:
            return cache[key]
        policy_files = []
        for name in git(self.repo, "ls-tree", "--name-only", key, check=False).splitlines():
            if ai_markers.is_non_attributable_config_path(name):
                policy_files.append(name)
        extra = [".github/copilot-instructions.md", "CONTRIBUTING.md", "SECURITY.md", "README.md"]
        extra_blobs = blobs_at_many(self.repo, [key], extra).get(key, [])
        extra_raw = read_objects(self.repo, [b for b in extra_blobs if b])
        for path, oid in zip(extra, extra_blobs):
            if not oid:
                continue
            if ai_markers.is_non_attributable_config_path(path):
                policy_files.append(path)
                continue
            data = extra_raw.get(oid)
            if data and _AI_POLICY_MENTION_RE.search(data.decode("utf-8", errors="replace")):
                policy_files.append(path)
        result = sorted(set(policy_files))
        cache[key] = result
        if key == "HEAD":
            self._policy_files = result
        return result

    def head_policy_files(self) -> list[str]:
        return self.policy_files_at("HEAD")

    def anti_attribution_policy(self, ref: str = "HEAD") -> dict:
        key = ref or "HEAD"
        if key not in self._anti_attr_cache:
            self._anti_attr_cache[key] = detect_anti_attribution_policy(self.repo, ref=key)
        return self._anti_attr_cache[key]

    def disclosure_convention_fast(self, commit_sha_val: str | None, iso_date: str | None, *, window_days: int = 90) -> dict:
        """O(log N) cached disclosure_convention check (<0.05ms after one-time repo AI index)."""
        if not iso_date:
            return {
                "disclosure_convention": "NO_DATE",
                "target_commit": commit_sha_val,
                "target_date": None,
                "window_commits_scanned": 0,
                "witness_commits": [],
                "policy_files": [],
            }
        try:
            ts = datetime.fromisoformat(iso_date.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return {
                "disclosure_convention": "NO_DATE",
                "target_commit": commit_sha_val,
                "target_date": iso_date,
                "window_commits_scanned": 0,
                "witness_commits": [],
                "policy_files": [],
            }
        times, records = self.ai_commit_index()
        delta = window_days * 86400
        lo = bisect.bisect_left(times, ts - delta)
        hi = bisect.bisect_right(times, ts + delta)
        witnesses = [r for r in records[lo:hi] if r["sha"] != commit_sha_val][:10]
        policy_files = self.policy_files_at(commit_sha_val or "HEAD")
        convention = (
            "CONVENTION_PRESENT_UNUSED" if witnesses
            else "POLICY_MENTIONS_AI" if policy_files
            else "CONVENTION_NOT_OBSERVED"
        )
        return {
            "disclosure_convention": convention,
            "target_commit": commit_sha_val,
            "target_date": iso_date,
            "window_days": window_days,
            "window_commits_scanned": len(times),
            "witness_commits": witnesses,
            "policy_files": policy_files,
            "indexed": True,
        }


def commits(repo, shas):
    raws = read_objects(repo, shas)
    out = [describe(sha, raws.get(sha)) for sha in shas]
    notes_map = commit_notes(repo, shas)
    if notes_map:
        for info in out:
            notes = notes_map.get(info["sha"])
            if not notes:
                continue
            cdate = (info.get("author") or {}).get("date") or (info.get("committer") or {}).get("date")
            info["git_notes"] = notes
            for n in notes:
                nhits = ai_markers.scan_git_notes(n["text"], commit_date=cdate)
                if nhits:
                    info["marker_leads"] = [*info.get("marker_leads", []), *nhits]
                    info["attributable_markers"] = [*info.get("attributable_markers", []), *[h for h in nhits if h.get("attributable")]]
    return out


def brief(info):
    return {"sha": info["sha"], "subject": info.get("subject"),
            "author": info.get("author"), "identity_class": info.get("identity_class"),
            "committer_date": (info.get("committer") or {}).get("date"),
            "parents": info.get("parents"), "marker_leads": info.get("marker_leads", []),
            "attributable_markers": info.get("attributable_markers", [])}


def text_matches(pattern, blobs):
    matched, unreadable = set(), set()
    for oid, data in blobs.items():
        if data is None:
            unreadable.add(oid)
        elif pattern.search(data.decode("utf-8", errors="replace")):
            matched.add(oid)
    return matched, unreadable


def cmd_commit(args):
    shas = [commit_sha(args.repo, ref) for ref in args.sha]
    result = commits(args.repo, shas)
    summary = [{"sha": c["sha"], "author": c["author"], "subject": c["subject"],
                "trailers": c["trailers"], "marker_leads": c["marker_leads"]} for c in result]
    return {"commits": result}, None, summary


ZERO_OID = "0" * 40


def _parse_diff_tree_raw(listing: str) -> list[dict]:
    """Parse `git diff-tree -r --root --no-commit-id --raw --no-abbrev --no-renames` output."""
    rows = []
    for line in listing.splitlines():
        if not line.startswith(":"):
            continue
        meta, _, path = line.partition("\t")
        parts = meta.split()
        if len(parts) < 5 or not path:
            continue
        parent_blob = None if parts[2] == ZERO_OID else parts[2]
        child_blob = None if parts[3] == ZERO_OID else parts[3]
        rows.append({
            "path": path,
            "in_parent": parent_blob is not None,
            "in_child": child_blob is not None,
            "parent_blob": parent_blob,
            "child_blob": child_blob,
            "changed": parent_blob != child_blob,
        })
    return rows


def _detect_renames(repo, parent: str | None, sha: str, filter_paths: list[str] | None = None) -> list[dict]:
    """Detect move/rename refactors via `git diff-tree -M` without triggering blob fetches on partial clones."""
    if not parent or is_partial_clone(repo):
        return []
    out = git(repo, "diff-tree", "-r", "--no-commit-id", "--raw", "--no-abbrev", "-M", parent, sha, check=False)
    renames = []
    wanted = set(filter_paths) if filter_paths else None
    for line in out.splitlines():
        if not line.startswith(":"):
            continue
        meta, _, rest = line.partition("\t")
        parts = meta.split()
        if len(parts) < 5 or not parts[4].startswith("R"):
            continue
        pair = rest.split("\t")
        if len(pair) != 2:
            continue
        old_path, new_path = pair
        if wanted is not None and new_path not in wanted and old_path not in wanted:
            continue
        score = int(parts[4][1:]) if parts[4][1:].isdigit() else None
        renames.append({
            "status": parts[4],
            "similarity": score,
            "old_path": old_path,
            "new_path": new_path,
            "parent_blob": None if parts[2] == ZERO_OID else parts[2],
            "child_blob": None if parts[3] == ZERO_OID else parts[3],
        })
    return renames


def cmd_parent_diff(args):
    sha = commit_sha(args.repo, args.sha)
    info = commits(args.repo, [sha])[0]
    parents = info["parents"] or [None]
    comparisons, raw = [], []
    for parent in parents:
        if args.path:
            paths = args.path
            revs = [sha] + ([parent] if parent else [])
            resolved = blobs_at_many(args.repo, revs, paths)
            child = resolved[sha]
            before = resolved[parent] if parent else [None] * len(paths)
            path_rows = [
                {"path": p, "in_parent": b is not None, "in_child": c is not None,
                 "parent_blob": b, "child_blob": c, "changed": b != c}
                for p, b, c in zip(paths, before, child)
            ]
        else:
            listing = git(args.repo, "diff-tree", "-r", "--root", "--no-commit-id", "--raw", "--no-abbrev",
                          "--no-renames", *([parent, sha] if parent else [sha]))
            path_rows = _parse_diff_tree_raw(listing)
        renames = _detect_renames(args.repo, parent, sha, args.path or None)
        changed_paths = [p["path"] for p in path_rows if p["changed"]]
        only_config = bool(changed_paths) and all(ai_markers.is_non_attributable_config_path(p) for p in changed_paths)
        comparisons.append({
            "parent": parent,
            "paths": path_rows,
            "renames": renames,
            "only_non_attributable_config_paths": only_config,
        })
        if getattr(args, "no_patch", False):
            diff = None
        else:
            try:
                diff = (git(args.repo, "diff", parent, sha, "--", *args.path) if parent
                        else git(args.repo, "diff-tree", "-p", "--root", sha, "--", *args.path))
            except ToolError as exc:
                diff = (f"(diff unavailable: {exc}; the blobs are not local - rerun with --fetch-missing "
                        "in your own scratch clone)\n")
                comparisons[-1]["diff_unavailable"] = True
            raw.append(f"### {parent or '(root)'} -> {sha}\n{diff}")
    summary = [{"parent": c["parent"],
                "only_non_attributable_config_paths": c["only_non_attributable_config_paths"],
                "renames": c["renames"],
                "paths": [{k: p[k] for k in ("path", "in_parent", "in_child", "changed")}
                          for p in c["paths"]]} for c in comparisons]
    return {"commit": brief(info), "comparisons": comparisons}, ("\n".join(raw) if raw else None), summary


def branch_tip(repo, name):
    for ref in (name, f"refs/heads/{name}", f"refs/remotes/origin/{name}"):
        oid = resolve(repo, [f"{ref}^{{commit}}"])[0]
        if oid:
            return ref, oid
    raise ToolError(f"branch {name} not found in {repo}")


def first_content(repo, chain, path, target, pattern, *, tip=None, chain_pos=None):
    """Find the first commit on first-parent `chain` carrying `target` blob or `pattern`.

    Uses path-scoped `git rev-list --first-parent -- <path>` so only commits that actually
    modify `path` are inspected (100x-5000x faster on deep repos), while preserving exact
    unreadable-state counts on partial clones.
    """
    if not chain:
        return None, None, [], 0
    if tip is not None and chain_pos is not None:
        touched = git(repo, "rev-list", "--first-parent", "--reverse", tip, "--", path).split()
        # Always include chain[0] if not in touched so initial tree state (if path existed from root/graft) is accounted for.
        touched_positions = sorted({chain_pos[c] for c in touched if c in chain_pos})
        if not touched_positions or touched_positions[0] != 0:
            touched_positions = [0, *touched_positions]
        sample_revs = [chain[i] for i in touched_positions]
        sample_oids = blob_at(repo, sample_revs, path)
        if pattern:
            matched, unreadable = text_matches(pattern, read_objects(repo, [o for o in set(sample_oids) if o]))
        else:
            matched, unreadable = {target} if target else set(), set()
        unknown_before = 0
        total_len = len(chain)
        for idx, pos in enumerate(touched_positions):
            oid = sample_oids[idx]
            if oid in matched:
                return pos, oid, sorted(unreadable), unknown_before
            if oid in unreadable:
                next_pos = touched_positions[idx + 1] if idx + 1 < len(touched_positions) else total_len
                unknown_before += next_pos - pos
        return None, None, sorted(unreadable), unknown_before
    oids = blob_at(repo, chain, path)
    if pattern:
        matched, unreadable = text_matches(pattern, read_objects(repo, [o for o in set(oids) if o]))
    else:
        matched, unreadable = {target} if target else set(), set()
    for index, oid in enumerate(oids):
        if oid in matched:
            return index, oid, sorted(unreadable), sum(1 for o in oids[:index] if o in unreadable)
    return None, None, sorted(unreadable), sum(1 for o in oids if o in unreadable)


def pattern_specificity(repo, sha, path, pattern):
    info = commits(repo, [sha])[0]
    parent = (info.get("parents") or [None])[0]
    revs = [sha] + ([parent] if parent else [])
    oids = blob_at(repo, revs, path)
    child = oids[0]
    before = oids[1] if parent else None
    blobs = read_objects(repo, [b for b in (child, before) if b])

    def matches(blob):
        if blob is None:
            return False
        data = blobs.get(blob)
        return None if data is None else bool(pattern.search(data.decode("utf-8", errors="replace")))
    result = {"commit_matches": matches(child), "parent": parent, "parent_matches": matches(before)}
    if result["parent_matches"]:
        result["warning"] = "the pattern already matches the parent, so it does not isolate this change"
    elif result["commit_matches"] is False:
        result["warning"] = "the pattern does not match the commit itself"
    return result


def cmd_landing(args):
    sha = commit_sha(args.repo, args.sha)
    pattern = re.compile(args.pattern) if args.pattern else None
    targets = dict(zip(args.path, blobs_at_many(args.repo, [sha], args.path).get(sha, []))) if args.path else {}
    results = []
    for name in args.branch:
        ref, tip = branch_tip(args.repo, name)
        chain = git(args.repo, "rev-list", "--first-parent", "--reverse", tip).split()
        chain_pos = {c: i for i, c in enumerate(chain)}
        entry = {"branch": name, "ref": ref, "tip": tip, "first_parent_length": len(chain),
                 "on_first_parent": sha in chain_pos, "ancestry_landing": None, "content_landing": []}
        if not entry["on_first_parent"] and is_ancestor(args.repo, sha, tip):
            # Single O(1)-subprocess ancestry lookup instead of O(log N) merge-base spawns.
            descendants = git(args.repo, "rev-list", "--ancestry-path", f"{sha}..{tip}").split()
            lo = min((chain_pos[c] for c in descendants if c in chain_pos), default=None)
            if lo is None:
                lo, hi = 0, len(chain) - 1
                while lo < hi:
                    mid = (lo + hi) // 2
                    if is_ancestor(args.repo, sha, chain[mid]):
                        hi = mid
                    else:
                        lo = mid + 1
            landing = commits(args.repo, [chain[lo]])[0]
            entry["ancestry_landing"] = {**brief(landing), "first_parent_index": lo,
                                         "first_parent_contains": False if lo == 0 else
                                         is_ancestor(args.repo, sha, landing["parents"][0])}
        for path in args.path:
            index, oid, unreadable, unknown = first_content(
                args.repo, chain, path, targets[path], pattern, tip=tip, chain_pos=chain_pos
            )
            found = {"path": path, "match": "pattern" if pattern else "child_blob",
                     "target_blob": None if pattern else targets[path], "unreadable_blobs": unreadable,
                     "unreadable_states_before": unknown,
                     "landing": None}
            if pattern:
                found["pattern_check"] = pattern_specificity(args.repo, sha, path, pattern)
            if index is not None:
                found["landing"] = {**brief(commits(args.repo, [chain[index]])[0]),
                                    "first_parent_index": index, "blob": oid}
            entry["content_landing"].append(found)
        results.append(entry)
    summary = [{"branch": e["branch"], "on_first_parent": e["on_first_parent"],
                "ancestry_landing": (e["ancestry_landing"] or {}).get("sha"),
                "content_landing": {c["path"]: (c["landing"] or {}).get("sha") for c in e["content_landing"]}}
               for e in results]
    return {"commit": sha, "branches": results}, None, summary


def boundaries(rows, key):
    lines = defaultdict(list)
    for row in rows:
        lines[row["line"]].append(row)
    out = {}
    for line, members in lines.items():
        first = next((i for i, r in enumerate(members) if r[key]), None)
        before = members if first is None else members[:first]
        known = [r for r in before if r[key] is False]
        out[line] = {"tags": len(members), "latest": members[-1]["tag"],
                     "first_with": None if first is None else members[first]["tag"],
                     "last_without": known[-1]["tag"] if known else None,
                     "unknown": [r["tag"] for r in members if r[key] is None],
                     "without_after_first": [] if first is None else
                     [r["tag"] for r in members[first + 1:] if r[key] is False]}
    return out


def cmd_releases(args):
    sha = commit_sha(args.repo, args.commit) if args.commit else None
    pattern = re.compile(args.pattern) if args.pattern else None
    # Git's default version sort places a final tag before a suffix such as rc0.
    sort_config = []
    for stage in ("dev", "snapshot", "nightly", "canary", "alpha", "a", "beta", "b", "preview", "pre", "rc"):
        for separator in ("", "-", "."):
            for spelling in (stage, stage.upper()):
                sort_config.extend(("-c", "versionsort.suffix=" + separator + spelling))
    listing = git(args.repo, *sort_config, "for-each-ref", "--sort=version:refname",
                  "--format=%(refname:short)%09%(creatordate:iso-strict)", "refs/tags").splitlines()
    tags = [line.split("\t") for line in listing if line]
    peeled = resolve(args.repo, [f"refs/tags/{t}^{{commit}}" for t, _ in tags])
    contains = set(git(args.repo, "for-each-ref", "--contains", sha, "--format=%(refname:short)",
                       "refs/tags").split()) if sha else set()
    blob = args.blob or (blob_at(args.repo, [sha], args.path)[0] if sha and args.path else None)
    content = {}
    unreadable = []
    if args.path:
        found = iter(blob_at(args.repo, [c for c in peeled if c], args.path))
        oids = [next(found) if c else None for c in peeled]
        if pattern:
            matched, unreadable = text_matches(pattern, read_objects(args.repo, [o for o in set(oids) if o]))
        else:
            matched = {blob} if blob else set()
        content = {t: (oid, None if oid in unreadable else oid in matched) for (t, _), oid in zip(tags, oids)}
    published = {}
    if args.github:
        for item in run_gh(["api", f"repos/{args.github}/releases", "--paginate", "--jq",
                            ".[] | {tag_name, prerelease, draft, published_at, created_at}"], lines=True):
            published[item["tag_name"]] = item
    rows = []
    for (tag, created), commit in zip(tags, peeled):
        nums = re.findall(r"\d+", tag)
        row = {"tag": tag, "commit": commit, "created": created, "line": ".".join(nums[:args.line_depth]) or tag,
               "prerelease": bool(PRERELEASE.search(tag)), "contains_commit": tag in contains if sha else None}
        if args.path:
            row["blob"], row["carries"] = content[tag]
        if args.github:
            row["github_release"] = published.get(tag)
        rows.append(row)
    result = {"commit": sha, "path": args.path, "blob": None if pattern else blob,
              "pattern": args.pattern, "unreadable_blobs": sorted(unreadable), "tags": rows}
    summary = {}
    if sha and pattern and args.path:
        result["pattern_check"] = summary["pattern_check"] = pattern_specificity(args.repo, sha, args.path, pattern)
    if sha:
        result["by_ancestry"] = summary["by_ancestry"] = boundaries(rows, "contains_commit")
    if args.path:
        result["by_content"] = summary["by_content"] = boundaries(rows, "carries")
    return result, None, summary


def _parse_raw_paths_for_blobs(stdout_bytes: bytes, targets: set[bytes]) -> set[str]:
    paths = set()
    for line in stdout_bytes.splitlines():
        if line.startswith(b":"):
            meta, _, path = line.partition(b"\t")
            if targets & set(meta.split()[2:4]):
                paths.add(path.decode("utf-8", errors="replace"))
    return paths


def discover_paths(repo, universe, blobs, reachable=None):
    """Discover every path where any target blob appears across reachable and unreachable commits.

    Uses Git's native `--find-object=<blob>` on reachable history (100x-1000x faster than
    unfiltered full-history diffing) and deduplicates unreachable commits by root tree so
    shared-tree dangling commits add zero diff overhead.
    """
    if not blobs:
        return set()
    targets = {b.encode() for b in blobs}
    paths = set()
    use_find_obj = len(blobs) <= 5 and not is_partial_clone(repo)

    # 1. Fast reachable discovery using native C `--find-object`
    if reachable is not None:
        if use_find_obj:
            for blob in blobs:
                proc = subprocess.run(
                    ["git", "-C", str(repo), "log", "--all", "--root", "--no-renames",
                     "--diff-merges=separate", "--raw", "--no-abbrev", "--format=", f"--find-object={blob}"],
                    capture_output=True, env=ENV,
                )
                if proc.returncode:
                    raise ToolError(f"git log --find-object: {proc.stderr.decode(errors='replace').strip()[:500]}")
                paths |= _parse_raw_paths_for_blobs(proc.stdout, targets)
        else:
            proc = subprocess.run(
                ["git", "-C", str(repo), "log", "--all", "--root", "--no-renames",
                 "--diff-merges=separate", "--raw", "--no-abbrev", "--format="],
                capture_output=True, env=ENV,
            )
            if proc.returncode:
                raise ToolError(f"git log --all --raw: {proc.stderr.decode(errors='replace').strip()[:500]}")
            paths |= _parse_raw_paths_for_blobs(proc.stdout, targets)

        unreachable = [c for c in universe if c not in reachable]
        if not unreachable:
            return paths
        # Deduplicate unreachable commits by root tree; skip any tree already present in reachable commits.
        reach_list = list(reachable)
        reach_trees = set(t for t in resolve(repo, [f"{c}^{{tree}}" for c in reach_list]) if t) if reach_list else set()
        unreach_trees = resolve(repo, [f"{c}^{{tree}}" for c in unreachable])
        seen_trees = set(reach_trees)
        todo = []
        for c, t in zip(unreachable, unreach_trees):
            if t and t not in seen_trees:
                seen_trees.add(t)
                todo.append(c)
        if not todo:
            return paths
    else:
        todo = list(universe)

    if not todo:
        return paths

    # 2. Scan remaining unreachable distinct-tree commits
    def _scan_commits(commit_list, extra_args=()):
        proc = subprocess.Popen(
            ["git", "-C", str(repo), "log", "--no-walk", "--stdin", "--root", "--no-renames",
             "--diff-merges=separate", "--raw", "--no-abbrev", "--format=", *extra_args],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV,
        )
        feeder = threading.Thread(target=lambda: (proc.stdin.write(("\n".join(commit_list) + "\n").encode()),
                                                  proc.stdin.close()))
        feeder.start()
        found = set()
        for line in proc.stdout:
            if line.startswith(b":"):
                meta, _, path = line.rstrip(b"\n").partition(b"\t")
                if targets & set(meta.split()[2:4]):
                    found.add(path.decode("utf-8", errors="replace"))
        feeder.join()
        error = proc.stderr.read().decode(errors="replace")
        if proc.wait():
            raise ToolError(f"git log --raw: {error.strip()[:500]}")
        return found

    if use_find_obj:
        for blob in blobs:
            paths |= _scan_commits(todo, (f"--find-object={blob}",))
    else:
        paths |= _scan_commits(todo)
    return paths


def cmd_carriers(args):
    blobs = list(dict.fromkeys(args.blob))
    for blob in blobs:
        if not SHA40.match(blob):
            raise ToolError(f"--blob needs a full 40-hex object id: {blob}")
    if not blobs and not (args.pattern and args.path):
        raise ToolError("give --blob, or --pattern with --path")
    pattern = re.compile(args.pattern) if args.pattern else None
    reachable_list = git(args.repo, "rev-list", "--all").split()
    reachable = set(reachable_list)
    if getattr(args, "reachable_only", False):
        universe = reachable_list
    else:
        listing = git(args.repo, "cat-file", "--batch-all-objects", "--unordered",
                      "--batch-check=%(objectname) %(objecttype)")
        universe = [line.split()[0] for line in listing.splitlines() if line.endswith(" commit")]
    discovered = discover_paths(args.repo, universe, blobs, reachable=reachable) if blobs else set()
    paths = list(dict.fromkeys([*args.path, *sorted(discovered)]))
    hits = []
    for path in paths:
        hits += [(c, path, oid) for c, oid in zip(universe, blob_at(args.repo, universe, path)) if oid]
    matched, unreadable = set(blobs), set()
    if pattern:
        found, unreadable = text_matches(pattern, read_objects(args.repo, [o for o in {h[2] for h in hits} if o not in matched]))
        matched |= found
    carriers = [(c, p, oid) for c, p, oid in hits if oid in matched]
    info = {c["sha"]: c for c in commits(args.repo, list(dict.fromkeys(c for c, _, _ in carriers)))}
    rows = []
    for commit, path, oid in carriers:
        meta = info[commit]
        rows.append({"commit": commit, "path": path, "blob": oid,
                     "match": "exact" if oid in blobs else "pattern", "reachable": commit in reachable,
                     "tree": meta.get("tree"), "parents": meta.get("parents"), "author": meta.get("author"),
                     "identity_class": meta.get("identity_class"),
                     "committer": meta.get("committer"), "subject": meta.get("subject"),
                     "trailers": meta.get("trailers"), "marker_leads": meta.get("marker_leads"),
                     "attributable_markers": meta.get("attributable_markers")})
    rows.sort(key=lambda r: ((r["committer"] or {}).get("date") or "", r["commit"], r["path"]))
    by_tree = defaultdict(set)
    for row in rows:
        by_tree[row["tree"]].add(row["commit"])
    state = repo_state(args.repo)
    gaps = []
    if getattr(args, "reachable_only", False):
        gaps.append("reachable-only scan: unreachable local commits were excluded")
    if state["is_shallow"]:
        gaps.append("shallow clone: commits beyond the shallow boundary are not local")
    if unreadable:
        gaps.append(f"{len(unreadable)} blobs at these paths are not local, so the pattern could not be read")
    gaps.append("covers local objects only; an object this clone never fetched (for example a "
                "pre-force-push PR head the host no longer serves) is outside the inventory")
    result = {"blobs": blobs, "pattern": args.pattern, "paths": {"given": args.path, "discovered": sorted(discovered)},
              "universe": {"commits": len(universe), "reachable": len(reachable & set(universe)),
                           "unreachable": len(set(universe) - reachable)},
              "carriers": rows, "commits_by_root_tree": {t: sorted(c) for t, c in sorted(by_tree.items())},
              "unreadable_blobs": sorted(unreadable),
              "completeness": {"complete_for_local_objects": not state["is_shallow"] and not unreadable and not getattr(args, "reachable_only", False),
                               "limits": gaps}}
    summary = {"universe": result["universe"], "paths": result["paths"],
               "carrier_commits": len({r["commit"] for r in rows}),
               "carriers": [{"commit": r["commit"][:12], "path": r["path"], "match": r["match"],
                             "reachable": r["reachable"], "author": (r["author"] or {}).get("name"),
                             "identity_class": r["identity_class"],
                             "marker_leads": len(r["marker_leads"] or []),
                             "attributable_markers": len(r["attributable_markers"] or [])} for r in rows],
               "completeness": result["completeness"]}
    return result, None, summary


def run_gh(argv, lines=False):
    proc = subprocess.run(["gh", *argv], capture_output=True, text=True)
    if proc.returncode:
        raise ToolError(f"gh {' '.join(argv[:2])}: {proc.stderr.strip()[:300]}")
    if lines:
        return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    return json.loads(proc.stdout) if proc.stdout.strip() else None


def cmd_github(args):
    responses = {}
    if args.what == "pr":
        numbers = list(args.number)
        if args.commit:
            pulls = run_gh(["api", f"repos/{args.slug}/commits/{args.commit}/pulls"])
            responses[f"commits/{args.commit}/pulls"] = pulls
            numbers += [p["number"] for p in pulls or [] if p["number"] not in numbers]
        prs = []
        for number in numbers:
            pull = run_gh(["api", f"repos/{args.slug}/pulls/{number}"])
            members = run_gh(["api", f"repos/{args.slug}/pulls/{number}/commits", "--paginate", "--jq",
                              ".[] | {sha, login: .author.login, author: .commit.author, "
                              "committer: .commit.committer, message: .commit.message}"], lines=True)
            responses[f"pulls/{number}"], responses[f"pulls/{number}/commits"] = pull, members
            body = pull.get("body") or ""
            prs.append({"number": number, "title": pull.get("title"), "state": pull.get("state"),
                        "user": (pull.get("user") or {}).get("login"), "created_at": pull.get("created_at"),
                        "merged_at": pull.get("merged_at"), "merge_commit_sha": pull.get("merge_commit_sha"),
                        "base": (pull.get("base") or {}).get("ref"), "head": (pull.get("head") or {}).get("ref"),
                        "body": body,
                        "body_leads": ai_markers.scan_pr_text(pull.get("title") or "", body, created_at=pull.get("created_at")),
                        "members": [{"sha": m["sha"], "login": m.get("login"), "author": m.get("author"),
                                     "subject": (m.get("message") or "").split("\n", 1)[0],
                                     "marker_leads": ai_markers.scan_commit(
                                         author=f"{(m.get('author') or {}).get('name', '')} <{(m.get('author') or {}).get('email', '')}>",
                                         message=m.get("message") or "",
                                         commit_date=(m.get("author") or {}).get("date"),
                                     )} for m in members]})
        result = {"slug": args.slug, "commit": args.commit, "pulls": prs}
        summary = [{"number": p["number"], "merged_at": p["merged_at"], "merge_commit_sha": p["merge_commit_sha"],
                    "members": len(p["members"]), "body_leads": p["body_leads"]} for p in prs]
    else:
        keep = ("{ghsa_id, cve_id, summary, state, severity, published_at, updated_at, withdrawn_at, "
                "html_url, vulnerabilities}")
        repo_advisories = run_gh(["api", f"repos/{args.slug}/security-advisories", "--paginate",
                                  "--jq", f".[] | {keep}"], lines=True)
        for item in repo_advisories:
            item["lifecycle"] = advisory_lifecycle.normalize_github_advisory(item, endpoint="repo")
        responses["security-advisories"] = repo_advisories
        global_advisories = []
        if args.package:
            ecosystem, _, name = args.package.partition(":")
            global_advisories = run_gh(["api", "-X", "GET", "advisories", "-f", f"ecosystem={ecosystem}",
                                        "-f", f"affects={name}", "-f", "per_page=100", "--paginate",
                                        "--jq", f".[] | {keep}"], lines=True)
            for item in global_advisories:
                item["lifecycle"] = advisory_lifecycle.normalize_github_advisory(item, endpoint="global")
            responses["advisories"] = global_advisories
        result = {"slug": args.slug, "repository_advisories": repo_advisories,
                  "global_advisories": global_advisories}
        summary = [{"ghsa_id": a.get("ghsa_id"), "cve_id": a.get("cve_id"), "published_at": a.get("published_at"),
                    "withdrawn_at": a.get("withdrawn_at"), "summary": a.get("summary")}
                   for a in [*repo_advisories, *global_advisories]]
    return result, json.dumps(responses, indent=1, ensure_ascii=False), summary


def fetch_url(url):
    if FETCH:
        return FETCH(url)
    with urlopen(Request(url, headers={"User-Agent": "radar-git"}), timeout=120) as response:
        return response.read()


def cmd_cve_history(args):
    identifier = args.identifier.upper()
    match = re.fullmatch(r"CVE-([0-9]{4})-([0-9]{4,})", identifier)
    if not match:
        raise ToolError("expected a CVE identifier")
    cutoff = datetime.fromisoformat(args.until.replace("Z", "+00:00"))
    if cutoff.tzinfo is None:
        raise ToolError("the archive cutoff needs a timezone")
    year, serial = match.groups()
    path = f"cves/{year}/{int(serial) // 1000}xxx/{identifier}.json"
    commits = run_gh(["api", "-X", "GET", "repos/CVEProject/cvelistV5/commits", "--paginate",
                      "-f", f"path={path}", "-f", f"until={cutoff.isoformat()}", "-f", "per_page=100",
                      "--jq", ".[] | {sha, date: .commit.committer.date}"], lines=True)
    if not commits:
        raise ToolError("no archive revisions found for this identifier by the cutoff")
    revisions, originals = [], {}
    for commit in reversed(commits):
        sha = commit["sha"]
        if not SHA40.fullmatch(sha) or datetime.fromisoformat(commit["date"].replace("Z", "+00:00")) > cutoff:
            raise ToolError("invalid or out-of-window archive revision")
        url = f"https://raw.githubusercontent.com/CVEProject/cvelistV5/{sha}/{path}"
        data = fetch_url(url)
        record = json.loads(data)
        meta, cna = record["cveMetadata"], record["containers"]["cna"]
        if meta["cveId"] != identifier:
            raise ToolError("archive record identifies another CVE")
        originals[sha] = data.decode("utf-8")
        revisions.append({"archive_commit": sha, "archived_at": commit["date"], "url": url,
                          "sha256": hashlib.sha256(data).hexdigest(), "state": meta["state"],
                          "issuer": cna["providerMetadata"], "title": cna.get("title"),
                          "rejectedReasons": cna.get("rejectedReasons", []),
                          "replacedBy": cna.get("replacedBy", []), "references": cna.get("references", [])})
    summary = [{key: rev[key] for key in ("archived_at", "state", "replacedBy")} for rev in revisions]
    return {"id": identifier, "until": args.until, "revisions": revisions, "original_records": originals}, None, summary


def registry_files(registry, package, version):
    if registry == "crates.io":
        release = quote(version, safe="")
        meta = json.loads(fetch_url(f"https://crates.io/api/v1/crates/{quote(package, safe='')}/{release}"))["version"]
        name = meta["crate"]
        if name.lower().replace("_", "-") != package.lower().replace("_", "-") or meta["num"] != version:
            raise ToolError("registry returned a different crate or version")
        crate = quote(name, safe="")
        filename = f"{crate}-{release}.crate"
        return [{"filename": filename, "url": f"https://static.crates.io/crates/{crate}/{filename}",
                 "kind": "crate", "published": meta["created_at"], "algorithm": "sha256", "expected": meta["checksum"]}]
    if registry == "pypi":
        meta = json.loads(fetch_url(f"https://pypi.org/pypi/{package}/{version}/json"))
        return [{"filename": f["filename"], "url": f["url"], "kind": f["packagetype"],
                 "published": f.get("upload_time_iso_8601"), "algorithm": "sha256",
                 "expected": f["digests"]["sha256"]} for f in meta["urls"]]
    if registry == "npm":
        meta = json.loads(fetch_url(f"https://registry.npmjs.org/{quote(package, safe='@')}/{version}"))
        dist = meta["dist"]
        algorithm, _, value = dist["integrity"].partition("-")
        return [{"filename": dist["tarball"].rsplit("/", 1)[1], "url": dist["tarball"], "kind": "tarball",
                 "published": None, "algorithm": algorithm,
                 "expected": base64.b64decode(value).hex()}]
    meta = json.loads(fetch_url(f"https://rubygems.org/api/v2/rubygems/{package}/versions/{version}.json"))
    platform = meta.get("platform") or "ruby"
    filename = f"{package}-{version}.gem" if platform == "ruby" else f"{package}-{version}-{platform}.gem"
    return [{"filename": filename, "url": f"https://rubygems.org/downloads/{filename}", "kind": "gem",
             "published": meta.get("created_at"), "algorithm": "sha256", "expected": meta["sha"]}]


def archive_members(filename, data):
    if filename.endswith((".whl", ".zip", ".egg")):
        archive = zipfile.ZipFile(io.BytesIO(data))
        return [(i.filename, i.file_size, lambda i=i: archive.read(i)) for i in archive.infolist() if not i.is_dir()]
    archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    if filename.endswith(".gem"):
        inner = archive.extractfile("data.tar.gz").read()
        archive = tarfile.open(fileobj=io.BytesIO(inner), mode="r:gz")
    return [(m.name, m.size, lambda m=m: archive.extractfile(m).read()) for m in archive.getmembers() if m.isfile()]


def cmd_artifact(args):
    pattern = re.compile(args.pattern) if args.pattern else None
    dest = Path(args.dest)
    dest.mkdir(parents=True, exist_ok=True)
    versions = []
    for version in args.version:
        files = []
        for item in registry_files(args.registry, args.package, version):
            if args.kind != "all" and item["kind"] != args.kind:
                continue
            data = fetch_url(item["url"])
            safe_name = Path(str(item["filename"])).name
            if not safe_name or safe_name in (".", "..") or safe_name != str(item["filename"]):
                raise ToolError(f"unsafe artifact filename: {item['filename']!r}")
            target_path = (dest / safe_name).resolve()
            if not target_path.is_relative_to(dest.resolve()):
                raise ToolError(f"artifact path escapes destination: {item['filename']!r}")
            target_path.write_bytes(data)
            actual = hashlib.new(item["algorithm"], data).hexdigest()
            members = archive_members(item["filename"], data)
            selected = [m for m in members if not args.glob or any(fnmatch.fnmatch(m[0], g) for g in args.glob)]
            matches = []
            if pattern:
                for name, size, read in selected:
                    if size > MAX_MEMBER:
                        continue
                    text = read().decode("utf-8", errors="replace")
                    lines = [n for n, line in enumerate(text.splitlines(), 1) if pattern.search(line)]
                    if lines:
                        matches.append({"member": name, "lines": lines[:50]})
            files.append({**item, "saved": str(dest / item["filename"]), "size": len(data),
                          "actual": actual, "digest_ok": actual == item["expected"],
                          "members_total": len(members), "glob_matches": [m[0] for m in selected] if args.glob else None,
                          "pattern_matches": matches if pattern else None})
        versions.append({"version": version, "files": files})
    summary = [{"version": v["version"], "files": [
        {"filename": f["filename"], "digest_ok": f["digest_ok"],
         "glob_matches": None if f["glob_matches"] is None else len(f["glob_matches"]),
         "pattern_members": None if f["pattern_matches"] is None else [m["member"] for m in f["pattern_matches"]]}
        for f in v["files"]]} for v in versions]
    return {"registry": args.registry, "package": args.package, "glob": args.glob,
            "pattern": args.pattern, "versions": versions}, None, summary


_LARGE_MIGRATION_SUBJECT_RE = re.compile(
    r"(?i)(?:\bmigrat(?:e|ion)\s+(?:to|from)\s+(?:typescript|esm|cjs|python|rust|go|v\d+)"
    r"|\bfold\s+[A-Za-z0-9_.-]+\s+(?:and\s+[A-Za-z0-9_.-]+\s+)?into\b"
    r"|\b(?:reformat|format\s+all|run\s+.*\b(?:black|prettier|gofmt|rustfmt|eslint|ruff)\b)"
    r"|\bmonorepo\s+(?:import|fold|merge|migration)\b"
    r"|\bimport(?:ed)?\s+from\s+external\s+repo\b)"
)
_PURE_FORMAT_SUBJECT_RE = re.compile(
    r"(?i)(?:\bcode\s+formatting\b|\bmake\s+format\b|\bauto[- ]?format\w*\b|\breformat\w*\b"
    r"|\bformat\s+(?:all|codebase|repo|files)\b|\bapply\s+.*\bformatting\b"
    r"|\b(?:black|isort|prettier|gofmt|rustfmt|clang-format|eslint|ruff)\s+(?:format\w*|style)\b)"
)

_AI_POLICY_MENTION_RE = re.compile(
    r"(?i)(?:ai[- ]generated|ai[- ]assisted|llm|claude|copilot|cursor|codex|generative\s+ai|coding\s+agent)"
    r"[^\n]{0,80}?(?:disclos|attribut|co-authored|policy|guideline|must\s+(?:note|mention|tag|state)|allowed|prohibit)"
    r"|(?:disclos|attribut|policy|guideline)[^\n]{0,80}?(?:ai[- ]generated|ai[- ]assisted|llm|generative\s+ai|coding\s+agent)"
)
_SQUASH_SUBJECT_RE = re.compile(r"\(#(\d+)\)\s*$")
_MULTI_COMMIT_BULLET_RE = re.compile(r"(?m)^\s*[*+-]\s+\S+")
_SQUASH_STAR_BULLET_RE = re.compile(r"(?m)^[ \t]*\*[ \t]+")
_RELEASE_BUNDLE_SUBJECT_RE = re.compile(
    r"(?i)(?:\b(?:chore|release|build)(?:\([^)]*\))?:\s*(?:bundle|release|bump|v?\d+\.\d+)|"
    r"\b(?:weekly|monthly)\s+bundle\b|\binitial\s+(?:commit|import|release)\b|"
    r"\bimport(?:ed)?\s+from\s+(?:svn|cvs|pijul|mercurial|hg|sourceforge|space)\b)"
)
_PR_REF_IN_TEXT_RE = re.compile(r"\(#(\d{1,7})\)")
_SIGNED_OFF_BY_RE = re.compile(r"(?im)^Signed-off-by:[ \t]*([^\n<>]+?)[ \t]*<([^<>\s]+)>")
_ANTI_ATTRIBUTION_POLICY_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:do\s+not|don'?t|never|must\s+not|avoid|refrain\s+from)\s+"
    r"(?:add|include|mention|put|credit|emit|leave|append|write|insert|sign\s+with)\b"
    r"[^\n]{0,80}?"
    r"\b(?:co[- ]?authored[- ]?by|generated[- ]?(?:with|by)|ai\s+attribution|ai\s+trailer|"
    r"claude|anthropic|copilot|cursor|codex|ai[- ]?assisted|ai[- ]?generated)\b"
    r"|\b(?:omit|strip|remove|suppress|forbid|prohibit|disable)\b[^\n]{0,50}?"
    r"\b(?:co[- ]?authored[- ]?by|ai\s+attribution|ai\s+trailers?|generated[- ]?with\s+(?:claude|ai))\b"
    r"|\bno\s+(?:co[- ]?authored[- ]?by|ai\s+attribution|ai\s+trailers?)\b"
    r"|\"?includeCoAuthoredBy\"?\s*:\s*false\b"
    r")"
)
_ANTI_ATTR_POLICY_CANDIDATES = (
    "CLAUDE.md",
    "AGENTS.md",
    ".cursorrules",
    ".github/copilot-instructions.md",
    ".claude/settings.json",
    ".claude/settings.local.json",
    "CONTRIBUTING.md",
    "README.md",
)


def detect_anti_attribution_policy(repo, ref: str = "HEAD") -> dict:
    """Detect active repository policies that explicitly instruct coding agents to omit AI attribution."""
    target_ref = ref or "HEAD"
    try:
        oids = blobs_at_many(repo, [target_ref], list(_ANTI_ATTR_POLICY_CANDIDATES)).get(target_ref, [])
    except ToolError:
        return {"suppressed": False, "ref": target_ref, "directives": []}
    raw_map = read_objects(repo, [b for b in oids if b])
    directives: list[dict] = []
    for path, oid in zip(_ANTI_ATTR_POLICY_CANDIDATES, oids):
        if not oid:
            continue
        blob = raw_map.get(oid)
        if not blob:
            continue
        text = blob.decode("utf-8", errors="replace")
        for line in text.splitlines():
            m = _ANTI_ATTRIBUTION_POLICY_RE.search(line)
            if m:
                directives.append({"path": path, "quote": line.strip()[:220]})
                break
    return {
        "suppressed": bool(directives),
        "ref": target_ref,
        "directives": directives,
    }


def analyze_squash_commit(commit_info: dict, changed_files_count: int = 0) -> dict:
    """Classify commit granularity and check for universal-AI vs mixed-AI squash attribution."""
    parents = commit_info.get("parents") or []
    subject = commit_info.get("subject") or ""
    message = commit_info.get("message") or ""
    body = message.partition("\n")[2]
    cdate = (commit_info.get("committer") or {}).get("date") or (commit_info.get("author") or {}).get("date")
    committer_email = ((commit_info.get("committer") or {}).get("email") or "").lower()
    attr_markers = commit_info.get("attributable_markers") or []
    is_merge = len(parents) > 1
    is_parentless_bulk_import = (not parents) and changed_files_count >= 15

    # Split GitHub/Forgejo squash bodies into individual `* member` blocks (excluding trailing global trailers)
    star_starts = [m.start() for m in _SQUASH_STAR_BULLET_RE.finditer(body)]
    member_blocks: list[str] = []
    if len(star_starts) >= 2:
        for i, pos in enumerate(star_starts):
            end = star_starts[i + 1] if i + 1 < len(star_starts) else len(body)
            block = body[pos:end].strip()
            # On the final block, strip trailing commit-wide Co-authored-by trailers after a blank line
            # ONLY if they appear after a separate non-trailer paragraph so global squash trailers aren't double-counted.
            if i == len(star_starts) - 1:
                chunks = [c.strip() for c in re.split(r"\n\s*\n", block) if c.strip()]
                if len(chunks) >= 2 and all(ln.lower().startswith("co-authored-by:") for ln in chunks[-1].splitlines() if ln.strip()):
                    # Check if earlier blocks had their own Co-authored-by; if not, the final trailer block is global
                    earlier_have_trailers = any("co-authored-by:" in b.lower() for b in member_blocks)
                    if not earlier_have_trailers:
                        block = "\n\n".join(chunks[:-1])
            member_blocks.append(block)

    blocks_with_ai = 0
    block_ai_tools: set[str] = set()
    block_ai_quotes: list[str] = []
    for block in member_blocks:
        bhits = [h for h in ai_markers.scan_commit(message=block, commit_date=cdate) if h.get("attributable")]
        if bhits:
            blocks_with_ai += 1
            for h in bhits:
                block_ai_tools.add(h["tool"])
                if len(block_ai_quotes) < 5:
                    block_ai_quotes.append(h["line"])

    pr_nums_in_msg = sorted(set(_PR_REF_IN_TEXT_RE.findall(message)))
    is_release_bundle = bool(_RELEASE_BUNDLE_SUBJECT_RE.search(subject)) or len(pr_nums_in_msg) >= 3
    squash_shape = (
        not is_merge
        and (
            committer_email == "noreply@github.com"
            or bool(_SQUASH_SUBJECT_RE.search(subject))
            or len(member_blocks) >= 2
        )
        and (
            len(member_blocks) >= 2
            or len(_MULTI_COMMIT_BULLET_RE.findall(body)) >= 2
            or len(commit_info.get("trailers") or []) >= 2
        )
    )

    is_ai_bot_author = commit_info.get("identity_class") == "AI_CODER_BOT"
    universal_ai_coverage = (
        (len(member_blocks) >= 2 and blocks_with_ai == len(member_blocks))
        or (squash_shape and is_ai_bot_author and bool(attr_markers))
    )
    mixed_ai_human_squash = (
        (len(member_blocks) >= 2 and 0 < blocks_with_ai < len(member_blocks))
        or (len(member_blocks) >= 2 and blocks_with_ai == 0 and bool(attr_markers) and not is_ai_bot_author)
        or (is_release_bundle and bool(attr_markers) and not universal_ai_coverage)
    )

    if is_parentless_bulk_import:
        kind = "PARENTLESS_BULK_IMPORT"
    elif is_release_bundle:
        kind = "RELEASE_OR_MULTI_PR_BUNDLE"
    elif universal_ai_coverage:
        kind = "UNIVERSAL_AI_SQUASH"
    elif mixed_ai_human_squash:
        kind = "MIXED_AI_SQUASH"
    elif squash_shape:
        kind = "SINGLE_PR_HUMAN_SQUASH"
    else:
        kind = "ATOMIC"

    return {
        "squash_kind": kind,
        "squash_shape": squash_shape,
        "is_parentless_bulk_import": is_parentless_bulk_import,
        "is_release_bundle": is_release_bundle,
        "member_blocks_count": len(member_blocks),
        "member_blocks_with_ai": blocks_with_ai,
        "universal_ai_coverage": universal_ai_coverage,
        "mixed_ai_human_squash": mixed_ai_human_squash,
        "universal_ai_tools": sorted(block_ai_tools),
        "universal_ai_quotes": block_ai_quotes,
        "pr_numbers": [int(n) for n in pr_nums_in_msg],
    }


def resolve_author_identity_extended(
    repo,
    commit_info: dict,
    *,
    first_party_author: dict | None = None,
) -> dict:
    """Resolve PLACEHOLDER / NAMED_NO_EMAIL commit identities using DCO trailers, committer,
    same-repo author correlation, or first-party forge metadata before conceding EVIDENCE_GAP."""
    base_class = commit_info.get("identity_class") or "PLACEHOLDER"
    author = commit_info.get("author") or {}
    author_name = (author.get("name") or "").strip()
    author_email = (author.get("email") or "").strip()
    cdate = (commit_info.get("committer") or {}).get("date") or author.get("date")

    if base_class in ("HUMAN", "HUMAN_GH_NOREPLY", "AI_CODER_BOT"):
        return {
            "identity_class": base_class,
            "base_identity_class": base_class,
            "resolved_via": "commit_header",
            "resolved_identity": f"{author_name} <{author_email}>".strip(),
        }

    # 1. DCO Signed-off-by trailer in commit message
    msg = commit_info.get("message") or ""
    a_first = author_name.lower().split()[0] if author_name else ""
    a_generic = author_name.lower() in ai_markers._PLACEHOLDER_NAMES
    for s_name, s_email in _SIGNED_OFF_BY_RE.findall(msg):
        cand_raw = f"{s_name.strip()} <{s_email.strip()}>"
        cls = ai_markers.classify_author_identity(cand_raw, commit_date=cdate)
        if cls["identity_class"] in ("HUMAN", "HUMAN_GH_NOREPLY"):
            s_low = s_name.strip().lower()
            if a_generic or not a_first or a_first in s_low or a_first in s_email.lower():
                return {
                    "identity_class": cls["identity_class"],
                    "base_identity_class": base_class,
                    "resolved_via": "signed_off_by_trailer",
                    "resolved_identity": cand_raw,
                }

    # 2. Matching non-bot committer identity
    committer = commit_info.get("committer") or {}
    c_name = (committer.get("name") or "").strip()
    c_email = (committer.get("email") or "").strip()
    if c_email and c_email.lower() != "noreply@github.com" and not ai_markers.is_non_ai_bot(c_name):
        c_raw = f"{c_name} <{c_email}>"
        c_cls = ai_markers.classify_author_identity(c_raw, commit_date=cdate)
        if c_cls["identity_class"] in ("HUMAN", "HUMAN_GH_NOREPLY"):
            if a_first and (author_name.lower() == c_name.lower() or a_first in c_name.lower() or a_first in c_email.lower()):
                return {
                    "identity_class": c_cls["identity_class"],
                    "base_identity_class": base_class,
                    "resolved_via": "matching_committer",
                    "resolved_identity": c_raw,
                }

    # 3. Same-repo author-name correlation (strict exact name match, zero conflicting AI-bot identities)
    if author_name and not a_generic and len(author_name) >= 3:
        raw_hits = git(
            repo, "log", "--all", "-n40", "--format=%an <%ae>",
            f"--author=^{re.escape(author_name)} <",
            check=False,
        ).splitlines()
        human_matches: list[tuple[str, str]] = []
        has_bot = False
        for line in raw_hits:
            line = line.strip()
            if not line:
                continue
            cls = ai_markers.classify_author_identity(line, commit_date=cdate)
            if cls["identity_class"] == "AI_CODER_BOT":
                has_bot = True
                break
            if cls["identity_class"] in ("HUMAN", "HUMAN_GH_NOREPLY") and cls["name"].lower() == author_name.lower():
                human_matches.append((cls["identity_class"], line))
        if human_matches and not has_bot:
            best_cls, best_raw = human_matches[0]
            return {
                "identity_class": best_cls,
                "base_identity_class": base_class,
                "resolved_via": "repo_author_correlation",
                "resolved_identity": best_raw,
            }

    # 4. Retained first-party forge account metadata (e.g. GitHub commit/PR API JSON)
    if isinstance(first_party_author, dict):
        login = str(first_party_author.get("login") or "").strip()
        atype = str(first_party_author.get("type") or "User").strip()
        synth_id = f"{login} <{login}@users.noreply.github.com>"
        is_ai_login = bool(
            re.search(
                r"(?i)(?:^|[-_])(?:claude|copilot|cursor|codex|devin|aider|openhands|opendevin|jules|junie|kilocode|swe-agent|anthropic|openai)(?:$|[-_])",
                login,
            )
            or ai_markers.classify_author_identity(synth_id)["identity_class"] == "AI_CODER_BOT"
            or ai_markers.scan_commit(author=synth_id)
        )
        if login and atype == "User" and not ai_markers.is_non_ai_bot(login) and not is_ai_login:
            return {
                "identity_class": "HUMAN_GH_NOREPLY",
                "base_identity_class": base_class,
                "resolved_via": "first_party_forge_account",
                "resolved_identity": synth_id,
            }

    return {
        "identity_class": base_class,
        "base_identity_class": base_class,
        "resolved_via": None,
        "resolved_identity": f"{author_name} <{author_email}>".strip(),
    }


def recover_aggregate_members_local(
    repo,
    sha: str,
    paths: list[str] | None = None,
    *,
    pr_numbers: list[int] | None = None,
    changed_files_count: int = 0,
    exclude_shas: set[str] | None = None,
    session: GitSession | None = None,
) -> list[dict]:
    """Bounded local member recovery for squash/aggregate commits via PR refs or exact blob matches."""
    found_shas: list[str] = []
    seen = {sha} | {s for s in (exclude_shas or ()) if s}

    # 1. Check local refs/pull/<N>/head if present
    for num in (pr_numbers or [])[:3]:
        pr_head = session.resolve_commit(f"refs/pull/{num}/head") if session else resolve(repo, [f"refs/pull/{num}/head^{{commit}}"])[0]
        if pr_head and pr_head != sha:
            cmd = ["log", "--no-merges", "-n20", "--format=%H", f"{sha}^..{pr_head}"]
            if paths:
                cmd.extend(["--", *paths])
            for cand in git(repo, *cmd, check=False).split():
                if SHA40.match(cand) and cand not in seen:
                    seen.add(cand)
                    found_shas.append(cand)

    # 2. On full (non-partial) clones, search for smaller non-descendant commits whose tree actually carries the exact blob
    if not found_shas and paths and not is_partial_clone(repo):
        blobs = blobs_at_many(repo, [sha], paths[:3]).get(sha, [])
        for path_i, blob in zip(paths[:3], blobs):
            if not blob:
                continue
            cands = git(repo, "log", "--all", "--no-merges", "-n8", f"--find-object={blob}", "--format=%H", check=False).split()
            for cand in cands:
                if SHA40.match(cand) and cand not in seen:
                    # Reject descendants (like later fixes that replaced the blob) and require candidate tree to carry `blob`
                    if is_ancestor(repo, sha, cand):
                        continue
                    c_blob = blobs_at_many(repo, [cand], [path_i]).get(cand, [None])[0]
                    if c_blob != blob:
                        continue
                    c_files = git(repo, "diff-tree", "-r", "--root", "--no-commit-id", "--name-only", cand, check=False).splitlines()
                    if c_files and (not changed_files_count or len(c_files) < changed_files_count):
                        seen.add(cand)
                        found_shas.append(cand)

    if not found_shas:
        return []
    if session is not None:
        return [brief(session.commit_info(s)) for s in found_shas]
    return [brief(c) for c in commits(repo, found_shas)]


def disclosure_convention_at(repo, commit: str | None = None, target_date: str | None = None,
                             *, window_days: int = 90, max_commits: int = 200) -> dict:
    """Deterministically measure a repo's contemporaneous AI disclosure convention around a commit/date.

    Returns one of CONVENTION_PRESENT_UNUSED, POLICY_MENTIONS_AI, CONVENTION_NOT_OBSERVED, NO_DATE,
    along with primary witness SHAs and policy file paths.
    """
    ref_sha = commit_sha(repo, commit) if commit else None
    iso_date = target_date
    if ref_sha and not iso_date:
        info = commits(repo, [ref_sha])[0]
        iso_date = (info.get("committer") or {}).get("date") or (info.get("author") or {}).get("date")
    if not iso_date:
        return {
            "disclosure_convention": "NO_DATE",
            "target_commit": ref_sha,
            "target_date": None,
            "window_commits_scanned": 0,
            "witness_commits": [],
            "policy_files": [],
        }
    try:
        dt = datetime.fromisoformat(iso_date.replace("Z", "+00:00"))
    except ValueError:
        return {
            "disclosure_convention": "NO_DATE",
            "target_commit": ref_sha,
            "target_date": iso_date,
            "window_commits_scanned": 0,
            "witness_commits": [],
            "policy_files": [],
        }
    since = (dt - timedelta(days=window_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    until = (dt + timedelta(days=window_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw_log = git(
        repo, "log", "--all", f"--since={since}", f"--until={until}", f"-n{max_commits}",
        "--format=%H%x1f%an <%ae>%x1f%cn <%ce>%x1f%aI%x1f%B%x1e",
        check=False,
    )
    witnesses = []
    scanned = 0
    for rec in raw_log.split("\x1e"):
        if not rec.strip():
            continue
        parts = rec.split("\x1f", 4)
        if len(parts) != 5:
            continue
        c_sha, c_author, c_committer, c_date, c_msg = parts
        c_sha = c_sha.strip()
        if c_sha == ref_sha:
            continue
        scanned += 1
        hits = ai_markers.scan_commit(author=c_author, committer=c_committer, message=c_msg, commit_date=c_date)
        attr = [h for h in hits if h.get("attributable")]
        if attr:
            witnesses.append({
                "sha": c_sha,
                "date": c_date,
                "tools": sorted({h["tool"] for h in attr}),
                "sample": attr[0]["line"][:160],
            })
            if len(witnesses) >= 10:
                break

    # Check repo tree at ref_sha (or HEAD) for AI config/policy files and CONTRIBUTING/SECURITY policy text.
    tree_ref = ref_sha or "HEAD"
    policy_files = []
    root_listing = git(repo, "ls-tree", "--name-only", tree_ref, check=False).splitlines()
    for name in root_listing:
        if ai_markers.is_non_attributable_config_path(name):
            policy_files.append(name)
    # Check .github/copilot-instructions.md and CONTRIBUTING/SECURITY docs without fetching missing blobs
    extra_candidates = [".github/copilot-instructions.md", "CONTRIBUTING.md", "SECURITY.md", "README.md"]
    extra_blobs = blobs_at_many(repo, [tree_ref], extra_candidates).get(tree_ref, [])
    extra_raw = read_objects(repo, [b for b in extra_blobs if b])
    for path, oid in zip(extra_candidates, extra_blobs):
        if not oid:
            continue
        if ai_markers.is_non_attributable_config_path(path):
            policy_files.append(path)
            continue
        data = extra_raw.get(oid)
        if data and _AI_POLICY_MENTION_RE.search(data.decode("utf-8", errors="replace")):
            policy_files.append(path)
    policy_files = sorted(set(policy_files))

    if witnesses:
        convention = "CONVENTION_PRESENT_UNUSED"
    elif policy_files:
        convention = "POLICY_MENTIONS_AI"
    else:
        convention = "CONVENTION_NOT_OBSERVED"

    return {
        "disclosure_convention": convention,
        "target_commit": ref_sha,
        "target_date": iso_date,
        "window_days": window_days,
        "window_commits_scanned": scanned,
        "witness_commits": witnesses,
        "policy_files": policy_files,
    }


def cmd_disclosure_convention(args):
    res = disclosure_convention_at(
        args.repo,
        commit=args.commit,
        target_date=args.date,
        window_days=args.window_days,
        max_commits=args.max_commits,
    )
    summary = {
        "disclosure_convention": res["disclosure_convention"],
        "window_commits_scanned": res["window_commits_scanned"],
        "witness_count": len(res["witness_commits"]),
        "policy_files": res["policy_files"],
    }
    return res, None, summary


def verify_bic_forensics(repo, intro_ref: str, *, fix_ref: str | None = None,
                         paths: list[str] | None = None, check_releases: bool = True,
                         session: GitSession | None = None) -> dict:
    """One-shot deterministic causal & false-positive-trap forensic verifier for a candidate BIC.

    Checks all known historical false-positive traps:
    1. ANACHRONISTIC_MARKER (AI marker predating tool existence)
    2. PRE_AI_ERA_COMMIT (commit predating earliest known coding agent 2022-06-01)
    3. PURE_RENAME_OR_MOVE (target path is a high-similarity rename/move refactor)
    4. MERGE_CARRIER / SQUASH_CARRIER_SHAPE (multi-parent merge or GitHub squash bundle)
    5. CONFIG_ONLY_COMMIT (only modifies non-attributable repo AI config files)
    6. FIX_ONLY_AI_MARKER (AI marker on fix_sha while absent on introducer_sha)
    7. BIC_EQUALS_FIX / FIX_PREDATES_BIC (broken temporal/ancestry ordering)
    8. UNRELEASED_VULNERABLE_WINDOW (every tag carrying introducer_sha already carries fix_sha)
    """
    if session is not None:
        intro_sha = session.resolve_commit(intro_ref)
        if not intro_sha:
            raise ToolError(f"{intro_ref} is not a commit in {repo}")
        fix_sha = session.resolve_commit(fix_ref) if fix_ref else None
        if fix_ref and not fix_sha:
            raise ToolError(f"{fix_ref} is not a commit in {repo}")
        intro = session.commit_info(intro_sha)
        fix = session.commit_info(fix_sha) if fix_sha else None
    else:
        intro_sha = commit_sha(repo, intro_ref)
        fix_sha = commit_sha(repo, fix_ref) if fix_ref else None
        shas = [intro_sha] + ([fix_sha] if fix_sha and fix_sha != intro_sha else [])
        loaded = {c["sha"]: c for c in commits(repo, shas)}
        intro = loaded[intro_sha]
        fix = loaded.get(fix_sha) if fix_sha else None

    intro_date = (intro.get("author") or {}).get("date") or (intro.get("committer") or {}).get("date")
    intro_date_day = intro_date[:10] if isinstance(intro_date, str) and len(intro_date) >= 10 else None
    pre_ai_era = bool(intro_date_day and intro_date_day < ai_markers.EARLIEST_KNOWN_CODING_AGENT_DATE)

    # Parent diff + rename/config check on first parent
    parent = intro["parents"][0] if intro.get("parents") else None
    listing = git(repo, "diff-tree", "-r", "--root", "--no-commit-id", "--raw", "--no-abbrev",
                  "--no-renames", *([parent, intro_sha] if parent else [intro_sha]))
    diff_rows = _parse_diff_tree_raw(listing)
    renames = _detect_renames(repo, parent, intro_sha, paths or None)
    changed_paths = [r["path"] for r in diff_rows if r["changed"]]
    only_config = bool(changed_paths) and all(ai_markers.is_non_attributable_config_path(p) for p in changed_paths)

    # Shape, squash-coverage, identity-recovery, and anti-attribution policy analysis
    is_merge = len(intro.get("parents") or []) > 1
    squash_analysis = analyze_squash_commit(intro, changed_files_count=len(changed_paths))
    squash_shape = squash_analysis["squash_shape"]
    extended_identity = resolve_author_identity_extended(repo, intro)
    anti_attr = (
        session.anti_attribution_policy(intro_sha)
        if session is not None
        else detect_anti_attribution_policy(repo, ref=intro_sha)
    )
    if not anti_attr["suppressed"]:
        # Also check HEAD if commit predates/misses root config or config sits on default branch
        head_anti = (
            session.anti_attribution_policy("HEAD")
            if session is not None
            else detect_anti_attribution_policy(repo, ref="HEAD")
        )
        if head_anti["suppressed"] and not pre_ai_era:
            anti_attr = head_anti

    intro_attr = intro.get("attributable_markers") or []
    intro_anachronistic = [h for h in (intro.get("marker_leads") or []) if h.get("date_plausible") is False]
    fix_attr = (fix.get("attributable_markers") or []) if fix else []

    fp_traps = []
    if pre_ai_era:
        fp_traps.append({
            "code": "PRE_AI_ERA_COMMIT",
            "severity": "high",
            "detail": f"Commit date {intro_date_day} predates earliest known coding agent ({ai_markers.EARLIEST_KNOWN_CODING_AGENT_DATE}).",
        })
    if intro_anachronistic:
        fp_traps.append({
            "code": "ANACHRONISTIC_MARKER",
            "severity": "high",
            "detail": "; ".join(h.get("warning", h["tool"]) for h in intro_anachronistic),
        })
    if only_config:
        fp_traps.append({
            "code": "CONFIG_ONLY_COMMIT",
            "severity": "high",
            "detail": f"Commit only modifies non-attributable AI config paths: {changed_paths}",
        })
    if renames:
        high_sim = [r for r in renames if (r.get("similarity") or 0) >= 80]
        if high_sim:
            fp_traps.append({
                "code": "PURE_RENAME_OR_MOVE",
                "severity": "high",
                "detail": f"High-similarity rename/move detected ({len(high_sim)} file(s)); verify parent tree before attributing introduction.",
                "renames": high_sim[:10],
            })
    if is_merge:
        fp_traps.append({
            "code": "MERGE_CARRIER",
            "severity": "high",
            "detail": f"Commit has {len(intro['parents'])} parents; decompose to atomic authoring member before attribution.",
        })
    elif squash_analysis["is_parentless_bulk_import"]:
        fp_traps.append({
            "code": "PARENTLESS_BULK_IMPORT",
            "severity": "high",
            "detail": f"Parentless root import modifying {len(changed_paths)} files; pre-import origin requires chronological or external-VCS check.",
        })
    elif squash_analysis["mixed_ai_human_squash"]:
        fp_traps.append({
            "code": "MIXED_AI_SQUASH",
            "severity": "high",
            "detail": (
                f"Squash/bundle carries AI attribution on only {squash_analysis['member_blocks_with_ai']}/"
                f"{squash_analysis['member_blocks_count']} member blocks; cannot attribute without member decomposition."
            ),
        })
    elif squash_shape and not squash_analysis["universal_ai_coverage"]:
        fp_traps.append({
            "code": "SQUASH_CARRIER_SHAPE",
            "severity": "medium",
            "detail": "Commit resembles a GitHub PR squash bundle with multiple sub-changes/trailers; decompose PR members.",
        })
    if anti_attr["suppressed"] and not pre_ai_era and not intro_attr:
        fp_traps.append({
            "code": "ANTI_ATTRIBUTION_POLICY_SUPPRESSION",
            "severity": "high",
            "detail": f"Active repository policy explicitly suppresses AI attribution trailers ({[d['path'] for d in anti_attr['directives']]}); absence of markers cannot prove NOT_AI.",
        })
    if (
        not is_merge
        and not pre_ai_era
        and (
            (len(changed_paths) >= 50 and _LARGE_MIGRATION_SUBJECT_RE.search(intro.get("subject") or ""))
            or (len(changed_paths) >= 5 and _PURE_FORMAT_SUBJECT_RE.search(intro.get("subject") or ""))
        )
    ):
        fp_traps.append({
            "code": "LARGE_MIGRATION_OR_REFORMAT",
            "severity": "high",
            "detail": (
                f"Bulk migration/fold/reformat commit modifying {len(changed_paths)} files "
                f"({(intro.get('subject') or '')[:80]}); verify pre-migration or pre-fold history "
                "before attributing defect introduction."
            ),
        })
    if fix_sha:
        if fix_sha == intro_sha:
            fp_traps.append({
                "code": "BIC_EQUALS_FIX",
                "severity": "high",
                "detail": "introducer_sha and fix_sha are identical.",
            })
        elif is_ancestor(repo, fix_sha, intro_sha):
            fp_traps.append({
                "code": "FIX_PREDATES_BIC",
                "severity": "high",
                "detail": f"fix_sha {fix_sha[:12]} is an ancestor of introducer_sha {intro_sha[:12]}.",
            })
        if fix_attr and not intro_attr:
            fp_traps.append({
                "code": "FIX_ONLY_AI_MARKER",
                "severity": "high",
                "detail": f"Attributable AI marker exists on fix_sha ({[h['tool'] for h in fix_attr]}) but NOT on introducer_sha.",
            })

    release_window = None
    if check_releases and fix_sha and fix_sha != intro_sha:
        intro_tags = set(git(repo, "for-each-ref", "--contains", intro_sha, "--format=%(refname:short)", "refs/tags").split())
        fix_tags = set(git(repo, "for-each-ref", "--contains", fix_sha, "--format=%(refname:short)", "refs/tags").split())
        vulnerable_tags = sorted(intro_tags - fix_tags)
        release_window = {
            "tags_containing_intro": len(intro_tags),
            "tags_containing_fix": len(fix_tags),
            "tags_shipping_vulnerable_only": len(vulnerable_tags),
            "sample_vulnerable_tags": vulnerable_tags[:10],
        }
        if intro_tags and not vulnerable_tags:
            fp_traps.append({
                "code": "UNRELEASED_VULNERABLE_WINDOW",
                "severity": "high",
                "detail": f"All {len(intro_tags)} tag(s) containing introducer_sha already contain fix_sha; verify by_content before concluding shipped exposure.",
            })

    disclosure = (
        session.disclosure_convention_fast(intro_sha, intro_date)
        if session is not None
        else disclosure_convention_at(repo, commit=intro_sha)
    )
    merge_members = [brief(m) for m in decompose_merge_members(repo, intro_sha, paths=paths)] if is_merge else []
    recovered_agg_members = (
        recover_aggregate_members_local(
            repo, intro_sha, paths=paths, pr_numbers=squash_analysis["pr_numbers"],
            changed_files_count=len(changed_paths), exclude_shas={fix_sha} if fix_sha else None,
            session=session,
        )
        if (squash_shape or squash_analysis["is_release_bundle"])
        and not is_merge
        and not squash_analysis["universal_ai_coverage"]
        and not squash_analysis["is_parentless_bulk_import"]
        and not pre_ai_era
        else []
    )
    suggested_ai_marker_state = "PRESENT" if (intro_attr or squash_analysis["universal_ai_coverage"]) else "ABSENT"
    suggested_fix_marker_state = ("PRESENT" if fix_attr else "ABSENT") if fix else "UNKNOWN"
    return {
        "introducer": brief(intro),
        "fix": brief(fix) if fix else None,
        "introducer_date": intro_date,
        "pre_ai_era": pre_ai_era,
        "identity_class": intro.get("identity_class"),
        "extended_identity": extended_identity,
        "changed_files_count": len(changed_paths),
        "only_non_attributable_config_paths": only_config,
        "renames": renames,
        "is_merge": is_merge,
        "merge_members": merge_members,
        "squash_shape": squash_shape,
        "squash_analysis": squash_analysis,
        "recovered_aggregate_members": recovered_agg_members,
        "anti_attribution_policy": anti_attr,
        "suggested_ai_marker_state": suggested_ai_marker_state,
        "suggested_fix_ai_marker_state": suggested_fix_marker_state,
        "disclosure": disclosure,
        "release_window": release_window,
        "fp_traps": fp_traps,
    }


def cmd_verify_bic(args):
    res = verify_bic_forensics(
        args.repo,
        args.intro,
        fix_ref=args.fix,
        paths=args.path or None,
        check_releases=not args.no_releases,
    )
    summary = {
        "introducer_sha": res["introducer"]["sha"],
        "identity_class": res["identity_class"],
        "pre_ai_era": res["pre_ai_era"],
        "suggested_ai_marker_state": res["suggested_ai_marker_state"],
        "suggested_fix_ai_marker_state": res["suggested_fix_ai_marker_state"],
        "disclosure_convention": res["disclosure"]["disclosure_convention"],
        "fp_trap_codes": [t["code"] for t in res["fp_traps"]],
    }
    return res, None, summary


def write_receipt(out, name, body, raw):
    out.mkdir(parents=True, exist_ok=True)
    path, n = out / f"{name}.json", 1
    while path.exists():
        n += 1
        path = out / f"{name}-{n}.json"
    if raw is not None:
        raw_path = path.with_suffix(".txt")
        raw_path.write_text(raw, encoding="utf-8")
        body["raw"] = {"path": raw_path.name, "sha256": hashlib.sha256(raw_path.read_bytes()).hexdigest()}
    path.write_text(json.dumps(body, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--out", required=True, type=Path, help="directory for the receipt (your evidence/)")
    common.add_argument("--name", help="receipt file name without extension")
    common.add_argument("--fetch-missing", action="store_true",
                        help="let git fetch objects a partial clone lacks; only in your own scratch clone")
    top = argparse.ArgumentParser(description="Deterministic history, release, carrier, PR and package queries with receipts")
    sub = top.add_subparsers(dest="command", required=True)

    p = sub.add_parser("commit", parents=[common], help="full metadata, trailers and AI-marker leads of commits")
    p.add_argument("--repo", required=True)
    p.add_argument("sha", nargs="+")

    p = sub.add_parser("parent-diff", parents=[common], help="compare a commit with each parent")
    p.add_argument("--repo", required=True)
    p.add_argument("--path", action="append", default=[])
    p.add_argument("--no-patch", action="store_true", help="skip generating unified diff text for fast structural checks")
    p.add_argument("sha")

    p = sub.add_parser("landing", parents=[common], help="first first-parent commit of a branch that carries a commit")
    p.add_argument("--repo", required=True)
    p.add_argument("--branch", action="append", required=True)
    p.add_argument("--path", action="append", default=[], help="also match content at this path (squash, cherry-pick)")
    p.add_argument("--pattern", help="content regex instead of the commit's exact blob")
    p.add_argument("sha")

    p = sub.add_parser("releases", parents=[common], help="which tags contain a commit or carry content")
    p.add_argument("--repo", required=True)
    p.add_argument("--commit")
    p.add_argument("--path")
    p.add_argument("--blob")
    p.add_argument("--pattern")
    p.add_argument("--line-depth", type=int, default=2)
    p.add_argument("--github", metavar="OWNER/REPO", help="add GitHub release metadata")

    p = sub.add_parser("carriers", parents=[common], help="every local commit whose tree carries a blob or pattern")
    p.add_argument("--repo", required=True)
    p.add_argument("--blob", action="append", default=[])
    p.add_argument("--path", action="append", default=[])
    p.add_argument("--pattern")
    p.add_argument("--reachable-only", action="store_true", help="scan only commits reachable from refs (faster in multi-pack stores)")

    p = sub.add_parser("disclosure-convention", parents=[common], help="measure contemporaneous AI disclosure convention around a commit or date")
    p.add_argument("--repo", required=True)
    p.add_argument("--commit")
    p.add_argument("--date")
    p.add_argument("--window-days", type=int, default=90)
    p.add_argument("--max-commits", type=int, default=200)

    p = sub.add_parser("verify-bic", parents=[common], help="deterministic forensic verifier and false-positive trap detector for a candidate BIC")
    p.add_argument("--repo", required=True)
    p.add_argument("--fix")
    p.add_argument("--path", action="append", default=[])
    p.add_argument("--no-releases", action="store_true")
    p.add_argument("intro")

    p = sub.add_parser("github", parents=[common], help="read-only GitHub PR and advisory queries")
    p.add_argument("what", choices=["pr", "advisories"])
    p.add_argument("--slug", required=True, metavar="OWNER/REPO")
    p.add_argument("--commit")
    p.add_argument("--number", type=int, action="append", default=[])
    p.add_argument("--package", metavar="ECOSYSTEM:NAME")

    p = sub.add_parser("cve-history", parents=[common], help="read dated issuer records from the CVE List archive")
    p.add_argument("identifier")
    p.add_argument("--until", required=True, metavar="TIMESTAMP", help="case source cutoff with timezone")

    p = sub.add_parser("artifact", parents=[common], help="download a published package, verify it, list members")
    p.add_argument("--registry", required=True, choices=["pypi", "npm", "rubygems", "crates.io"])
    p.add_argument("--package", required=True)
    p.add_argument("--version", action="append", required=True)
    p.add_argument("--dest", required=True, help="scratch directory for the downloaded files")
    p.add_argument("--kind", default="all")
    p.add_argument("--glob", action="append", default=[])
    p.add_argument("--pattern")
    return top


HANDLERS = {"commit": cmd_commit, "parent-diff": cmd_parent_diff, "landing": cmd_landing,
            "releases": cmd_releases, "carriers": cmd_carriers, "github": cmd_github,
            "cve-history": cmd_cve_history, "artifact": cmd_artifact,
            "disclosure-convention": cmd_disclosure_convention, "verify-bic": cmd_verify_bic}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    args = parser().parse_args(argv)
    started = utc_now()
    keys = {"commit": lambda: args.sha[0], "parent-diff": lambda: args.sha, "landing": lambda: args.sha,
            "releases": lambda: args.commit or args.path or "tags",
            "carriers": lambda: (args.blob or [args.pattern or "pattern"])[0],
            "github": lambda: f"{args.what}-{args.commit or args.slug}", "cve-history": lambda: args.identifier,
            "artifact": lambda: args.package,
            "disclosure-convention": lambda: args.commit or args.date or "window",
            "verify-bic": lambda: args.intro}
    key = re.sub(r"[^A-Za-z0-9._-]+", "-", str(keys[args.command]()))[:24]
    name = args.name or f"{args.command}-{key}-{started.replace(':', '').replace('-', '')}"
    body = {"schema": SCHEMA, "command": args.command, "argv": ["radar_git.py", *argv],
            "captured_utc": started, "repository": None, "exit": 0}
    try:
        if args.fetch_missing:
            allow_fetch(getattr(args, "repo", None))
        if getattr(args, "repo", None):
            body["repository"] = repo_state(args.repo)
        result, raw, summary = HANDLERS[args.command](args)
        body["summary"] = summary
        body["result"] = result
    except (ToolError, OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile) as exc:
        body.update(exit=1, error=f"{type(exc).__name__}: {exc}", summary=None)
        raw, summary = None, None
    body["finished_utc"] = utc_now()
    path = write_receipt(args.out, name, body, raw)
    print(json.dumps({"receipt": str(path), "exit": body["exit"], "error": body.get("error"),
                      "summary": summary}, indent=1, ensure_ascii=False))
    return body["exit"]


if __name__ == "__main__":
    sys.exit(main())
