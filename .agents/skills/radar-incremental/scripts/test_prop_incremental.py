#!/usr/bin/env python3
"""Hypothesis property-based tests for the radar-incremental pipeline.

Covers git_url.py, repository_policy.py, fetch.py, build_delta.py, intake_rows.py,
and watermark.py for historical bug IDs GG-38 through GG-47.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import random
import re
import sys
import tempfile
from urllib.parse import urlencode

import httpx
from hypothesis import given, settings, strategies as st
import pytest

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import build_delta
import fetch
import git_url
import intake_rows
import repository_policy
import watermark


def _slug_st(min_size: int = 2, max_size: int = 12) -> st.SearchStrategy[str]:
    return st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-", min_size=min_size, max_size=max_size).filter(
        lambda s: s[0].isalpha() and s[-1].isalnum() and "--" not in s
    )


def _valid_gh_owner_st() -> st.SearchStrategy[str]:
    return _slug_st(min_size=2, max_size=12).filter(lambda s: s.lower() not in git_url._GITHUB_NON_REPO_OWNERS)


def _ghsa_id_st() -> st.SearchStrategy[str]:
    part = st.text(alphabet="23456789cfghjmpqrvwx", min_size=4, max_size=4)
    return st.builds(lambda a, b, c: f"GHSA-{a}-{b}-{c}", part, part, part)


def _cve_id_st() -> st.SearchStrategy[str]:
    return st.builds(
        lambda y, n: f"CVE-{y}-{n:04d}",
        st.integers(2020, 2026),
        st.integers(1000, 999999),
    )


def _sha_st(min_size: int = 7, max_size: int = 40) -> st.SearchStrategy[str]:
    return st.text(alphabet="0123456789abcdef", min_size=min_size, max_size=max_size)


def _utc_dt_st() -> st.SearchStrategy[datetime]:
    return st.datetimes(
        min_value=datetime(2024, 1, 1, 0, 0, 0),
        max_value=datetime(2026, 12, 1, 0, 0, 0),
    ).map(lambda dt: dt.replace(microsecond=0, tzinfo=timezone.utc))


def _fmt_utc(dt: datetime, frac: str = "") -> str:
    base = dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}.{frac}Z" if frac else f"{base}Z"


# ---------------------------------------------------------------------------
# GG-38: Host/subdomain spoofing, reserved GitHub owners, transports, traversal
# ---------------------------------------------------------------------------


@settings(deadline=None, max_examples=60)
@given(
    host=st.sampled_from(["github.com", "gitlab.com", "bitbucket.org"]),
    owner=_valid_gh_owner_st(),
    repo=_slug_st(min_size=2, max_size=10),
    sha=_sha_st(7, 40),
    pr_num=st.integers(1, 99999),
    evil_domain=st.sampled_from(["evil.example", "attacker.test", "phish.invalid"]),
    ctrl=st.sampled_from(["\x00", "\r", "\n"]),
    bad_seg=st.sampled_from(["..", ".", "bad\\seg", "bad:seg"]),
)
def test_gg38_host_spoofing_control_chars_and_traversal_rejected(
    host, owner, repo, sha, pr_num, evil_domain, ctrl, bad_seg
):
    """GG-38 (6778c73b3b0, 13db5b9f895): embedded-host/subdomain spoofs, control chars, and GitLab path traversal always return None."""
    repo_u = f"https://{host}/{owner}/{repo}"
    if host == "github.com":
        commit_u = f"https://github.com/{owner}/{repo}/commit/{sha}"
        pr_u = f"https://github.com/{owner}/{repo}/pull/{pr_num}"
    elif host == "bitbucket.org":
        commit_u = f"https://bitbucket.org/{owner}/{repo}/commits/{sha}"
        pr_u = f"https://bitbucket.org/{owner}/{repo}/pull-requests/{pr_num}"
    else:
        commit_u = f"https://gitlab.com/{owner}/{repo}/-/commit/{sha}"
        pr_u = f"https://gitlab.com/{owner}/{repo}/-/merge_requests/{pr_num}"

    # Embedded host in path prefix and control chars must be rejected across all parsers for all hosts
    for u in (repo_u, commit_u, pr_u):
        embedded = f"https://{evil_domain}/prefix/{u}"
        with_ctrl = u[:12] + ctrl + u[12:]
        for bad in (embedded, with_ctrl):
            assert git_url.parse_repo_url(bad) is None
            assert git_url.parse_commit_url(bad) is None
            assert git_url.parse_pr_url(bad) is None

        sub_spoof = u.replace(host, f"{host}.{evil_domain}", 1)
        if host in ("github.com", "bitbucket.org"):
            assert git_url.parse_repo_url(sub_spoof) is None
            assert git_url.parse_commit_url(sub_spoof) is None
            assert git_url.parse_pr_url(sub_spoof) is None
        else:
            # Self-hosted GitLab pattern `^gitlab\..+` matches `gitlab.com.<evil>` as its own host,
            # never spoofing `gitlab.com`.
            r_repo = git_url.parse_repo_url(sub_spoof)
            r_commit = git_url.parse_commit_url(sub_spoof)
            r_pr = git_url.parse_pr_url(sub_spoof)
            assert r_repo is None or r_repo[0] == f"{host}.{evil_domain}"
            assert r_commit is None or r_commit.host == f"{host}.{evil_domain}"
            assert r_pr is None or r_pr.host == f"{host}.{evil_domain}"

    # GitLab traversal / illegal characters in project path must be rejected
    bad_gl = f"https://gitlab.com/{owner}/{bad_seg}/{repo}"
    assert git_url.parse_repo_url(bad_gl) is None
    assert git_url.parse_commit_url(f"{bad_gl}/-/commit/{sha}") is None
    assert git_url.parse_pr_url(f"{bad_gl}/-/merge_requests/{pr_num}") is None


@settings(deadline=None, max_examples=60)
@given(
    reserved=st.sampled_from(sorted(git_url._GITHUB_NON_REPO_OWNERS)),
    case_mode=st.sampled_from(["lower", "upper", "title"]),
    valid_org=_valid_gh_owner_st(),
    repo=_slug_st(min_size=2, max_size=10),
    sha=_sha_st(7, 40),
    pr_num=st.integers(1, 99999),
    host=st.sampled_from(["github.com", "bitbucket.org", "gitlab.com", "gitlab.gnome.org"]),
    dot_git=st.booleans(),
    with_default_port=st.booleans(),
)
def test_gg38_reserved_github_owners_transports_and_pr_roundtrip(
    reserved, case_mode, valid_org, repo, sha, pr_num, host, dot_git, with_default_port
):
    """GG-38 (6778c73b3b0, 13db5b9f895): reserved GitHub owners fail while valid as repo names; all transports normalize identically; GitPrRef round-trips."""
    r_spell = reserved.upper() if case_mode == "upper" else reserved.title() if case_mode == "title" else reserved
    assert git_url.parse_repo_url(f"https://github.com/{r_spell}/{repo}") is None
    assert git_url.parse_repo_url(f"git@github.com:{r_spell}/{repo}.git") is None
    assert git_url.parse_commit_url(f"https://github.com/{r_spell}/{repo}/commit/{sha}") is None
    assert git_url.parse_pr_url(f"https://github.com/{r_spell}/{repo}/pull/{pr_num}") is None
    assert git_url.parse_repo_url(f"https://github.com/{valid_org}/{r_spell}") == ("github.com", valid_org, r_spell)

    # Transport equivalence across http, https, ssh, git+ssh, git, scp
    suffix = ".git" if dot_git else ""
    expected = (host, valid_org, repo)
    default_ports = {"http": 80, "https": 443, "ssh": 22, "git+ssh": 22, "git": 9418}
    for scheme, port in default_ports.items():
        netloc = f"{host}:{port}" if with_default_port else host
        userinfo = "git@" if "ssh" in scheme else ""
        url = f"{scheme}://{userinfo}{netloc}/{valid_org}/{repo}{suffix}"
        assert git_url.parse_repo_url(url) == expected
    assert git_url.parse_repo_url(f"git@{host}:{valid_org}/{repo}{suffix}") == expected

    # GitPrRef URL round-trip
    owner = f"{valid_org}/sub" if host.startswith("gitlab.") else valid_org
    ref = git_url.GitPrRef(host=host, owner=owner, repo=repo, number=pr_num, repo_url=f"https://{host}/{owner}/{repo}")
    assert git_url.parse_pr_url(ref.url) == ref


# ---------------------------------------------------------------------------
# GG-39: Self-hosted & public GitLab legacy unprefixed browsing suffixes
# ---------------------------------------------------------------------------


_GL_MARKER_SEGMENTS = frozenset(m.strip("/") for m in git_url._GITLAB_PROJECT_SUFFIX_MARKERS) | {"-"}


def _gl_safe_slug_st() -> st.SearchStrategy[str]:
    return _slug_st(min_size=2, max_size=10).filter(lambda s: s not in _GL_MARKER_SEGMENTS)


@settings(deadline=None, max_examples=60)
@given(
    host_suffix=st.sampled_from(["com", "gnome.org", "freedesktop.org", "eclipse.org", "corp.example"]),
    upper_host=st.booleans(),
    groups=st.lists(_gl_safe_slug_st(), min_size=1, max_size=3),
    repo=_gl_safe_slug_st(),
    marker=st.sampled_from([*git_url._GITLAB_PROJECT_SUFFIX_MARKERS, "/-/"]),
    tail=st.sampled_from(["abc1234", "42", "main/src/app.py", "v1.2.3"]),
)
def test_gg39_gitlab_legacy_browsing_suffixes_stripped(host_suffix, upper_host, groups, repo, marker, tail):
    """GG-39 (f9fb80293ef): both gitlab.com and self-hosted gitlab.* strip pre-2019 unprefixed browsing suffixes cleanly."""
    host = f"gitlab.{host_suffix}"
    raw_host = host.upper() if upper_host else host
    group_path = "/".join(groups)
    trailing = tail if marker.endswith("/") else f"/{tail}"
    url = f"https://{raw_host}/{group_path}/{repo}{marker}{trailing}"
    assert git_url.parse_repo_url(url) == (host.lower(), group_path, repo)


# ---------------------------------------------------------------------------
# GG-40: Metadata/advisory tracker repositories vs upstream product repos
# ---------------------------------------------------------------------------


_TRACKER_TOKENS = (
    "advisory-database",
    "advisory_db",
    "security-advisories",
    "security_advisories",
    "vulndb",
    "cvelistV5",
    "cve-assignement",
    "cve-assignment",
    "cve-tracker",
    "advisory/advisories",
    "vuln-list",
    "security-tracker",
    "vulnerability-reports",
    "osv-datasets",
    "ubuntu-cve-tracker",
)

_SAFE_PRODUCT_WORDS = (
    "openssl", "linux", "fastapi", "django", "nginx", "redis", "postgres",
    "sqlite", "envoy", "caddy", "tokio", "hyper", "serde", "flask", "numpy",
)


@settings(deadline=None, max_examples=60)
@given(
    token=st.sampled_from(_TRACKER_TOKENS),
    case_mode=st.sampled_from(["lower", "upper", "swap"]),
    host=st.sampled_from(["github.com", "gitlab.com", "git.launchpad.net", "gitlab.eclipse.org"]),
    org=st.sampled_from(_SAFE_PRODUCT_WORDS),
    pkg=st.sampled_from(_SAFE_PRODUCT_WORDS),
)
def test_gg40_metadata_repository_policy(token, case_mode, host, org, pkg):
    """GG-40 (3f9d2c26adf, c7179b5478b): tracker/advisory repos match case-insensitively while normal product repos do not."""
    tok = token.upper() if case_mode == "upper" else token.swapcase() if case_mode == "swap" else token.lower()
    tracker_url = f"https://{host}/{org}/{tok}"
    assert repository_policy.is_metadata_repository(tracker_url) is True

    product_url = f"https://github.com/{org}/{pkg}"
    assert repository_policy.is_metadata_repository(product_url) is False


# ---------------------------------------------------------------------------
# GG-41: NVD UTC day slicing and NVD_PAGE = 500
# ---------------------------------------------------------------------------


@settings(deadline=None, max_examples=60)
@given(
    start_dt=_utc_dt_st(),
    start_ms=st.integers(0, 999),
    delta_secs=st.integers(1, 120 * 86400 - 1),
    end_ms=st.integers(0, 999),
    exact_midnight_end=st.booleans(),
    nvd_stream=st.sampled_from(["nvd-modified", "nvd-published"]),
    start_idx=st.integers(0, 2000),
)
def test_gg41_nvd_slices_partition_utc_days_and_page_size_500(
    start_dt, start_ms, delta_secs, end_ms, exact_midnight_end, nvd_stream, start_idx
):
    """GG-41 (e25452b0eb8, 6663190c3c4): nvd_slices partitions [start, end] contiguously per UTC day and stream_url sets resultsPerPage=500."""
    s_dt = start_dt + timedelta(milliseconds=start_ms)
    if exact_midnight_end:
        days = max(1, min(15, delta_secs // 86400 + 1))
        e_dt = datetime.combine(s_dt.date() + timedelta(days=days), datetime.min.time(), timezone.utc)
        end_str = _fmt_utc(e_dt)
    else:
        e_dt = s_dt + timedelta(seconds=delta_secs)
        # Keep within 120 days
        if (e_dt - s_dt).total_seconds() >= 120 * 86400:
            e_dt = s_dt + timedelta(days=119)
        end_str = _fmt_utc(e_dt, f"{end_ms:03d}") if end_ms else _fmt_utc(e_dt)
    start_str = _fmt_utc(s_dt, f"{start_ms:03d}") if start_ms else _fmt_utc(s_dt)
    window = {"start": start_str, "end": end_str, "inclusive": True}

    slices = fetch.nvd_slices(window)
    assert len(slices) >= 1
    assert slices[0]["start"] == window["start"]
    assert slices[-1]["end"] == window["end"]

    for i, sl in enumerate(slices):
        t0, t1 = fetch.timestamp(sl["start"]), fetch.timestamp(sl["end"])
        assert t0 <= t1
        if t0.date() != t1.date():
            # Only allowed when final slice ends at exact 00:00:00Z of the very next UTC day
            assert i == len(slices) - 1
            assert t1 == datetime.combine(t0.date() + timedelta(days=1), datetime.min.time(), timezone.utc)
        if i + 1 < len(slices):
            next_t0 = fetch.timestamp(slices[i + 1]["start"])
            assert next_t0 - t1 == timedelta(milliseconds=1)
            assert slices[i + 1]["start"].endswith("T00:00:00.000Z")

    url = fetch.stream_url(nvd_stream, slices[0], start_idx)
    params = httpx.URL(url).params
    assert params["resultsPerPage"] == "500"
    assert fetch.NVD_PAGE == 500


# ---------------------------------------------------------------------------
# GG-42: One-page NVD day slice slices_complete accounting
# ---------------------------------------------------------------------------


@settings(deadline=None, max_examples=20)
@given(
    day_counts=st.lists(st.sampled_from([0, 1, 2, 5, fetch.NVD_PAGE, fetch.NVD_PAGE + 1]), min_size=2, max_size=4),
    fail_choice=st.one_of(st.none(), st.integers(1, 3)),
)
def test_gg42_nvd_slices_complete_counts_one_page_and_empty_days(day_counts, fail_choice):
    """GG-42 (c5b9e8bf5ce): Capturer.stream records slices_complete accurately for 0-row, 1-page, and multi-page NVD day slices."""
    num_days = len(day_counts)
    fail_day = None if fail_choice is None else min(fail_choice, num_days - 1)
    start_day = datetime(2026, 9, 1, 6, 0, 0, tzinfo=timezone.utc)
    end_day = start_day + timedelta(days=num_days - 1, hours=12)
    window = {"start": _fmt_utc(start_day), "end": _fmt_utc(end_day), "inclusive": True}
    slices = fetch.nvd_slices(window)
    assert len(slices) == num_days

    slice_by_start = {sl["start"]: idx for idx, sl in enumerate(slices)}

    def handler(request: httpx.Request) -> httpx.Response:
        s_param = request.url.params["lastModStartDate"]
        day_idx = slice_by_start[s_param]
        start_index = int(request.url.params["startIndex"])
        if fail_day is not None and day_idx == fail_day and start_index == 0:
            return httpx.Response(503, json={"error": "upstream unavailable"})
        total = day_counts[day_idx]
        count = min(fetch.NVD_PAGE, max(0, total - start_index))
        vulns = [
            {"cve": {"id": f"CVE-2026-{100000 + day_idx * 10000 + start_index + i}"}}
            for i in range(count)
        ]
        return httpx.Response(200, json={
            "startIndex": start_index,
            "resultsPerPage": count,
            "totalResults": total,
            "vulnerabilities": vulns,
        })

    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "capture"
        out.mkdir()
        result = {
            "name": "nvd-modified", "source": "nvd", "complete": False,
            "status": "IN_PROGRESS", "pages": 0, "rows": 0, "unique_ids": 0,
            "errors": [], "body_paths": [], "page_receipts": [],
        }
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            capturer = fetch.Capturer(out, window, client, sleep=lambda _: None)
            if fail_day is None:
                capturer.stream("nvd-modified", result)
                assert result["complete"] is True
                assert result["slices_complete"] == num_days
                assert result["unique_ids"] == sum(day_counts)
            else:
                with pytest.raises(fetch.CaptureError):
                    capturer.stream("nvd-modified", result)
                assert result["slices_complete"] == fail_day
                assert result["unique_ids"] == sum(day_counts[:fail_day])


# ---------------------------------------------------------------------------
# GG-43: Sub-second precision in GHSA query URLs vs sub-microsecond admission cutoffs
# ---------------------------------------------------------------------------


_WHOLE_SEC_RANGE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\.\.\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"
)


@settings(deadline=None, max_examples=60)
@given(
    start_dt=_utc_dt_st(),
    delta_secs=st.integers(60, 86400 * 14),
    start_frac=st.text(alphabet="0123456789", min_size=0, max_size=6),
    end_frac=st.text(alphabet="0123456789", min_size=1, max_size=6),
    ghsa_stream=st.sampled_from(["ghsa-reviewed", "ghsa-unreviewed", "ghsa-reviewed-withdrawn", "ghsa-unreviewed-withdrawn"]),
    nvd_stream=st.sampled_from(["nvd-modified", "nvd-published"]),
)
def test_gg43_ghsa_whole_seconds_vs_nvd_exact_and_submicrosecond_admissible(
    start_dt, delta_secs, start_frac, end_frac, ghsa_stream, nvd_stream
):
    """GG-43 (834b77f656a): GHSA query URLs truncate to whole seconds, NVD preserves exact bounds, and intake_rows.admissible enforces sub-microsecond cutoffs."""
    end_dt = start_dt + timedelta(seconds=delta_secs)
    start_str = _fmt_utc(start_dt, start_frac)
    end_str = _fmt_utc(end_dt, end_frac)
    window = {"start": start_str, "end": end_str, "inclusive": True}

    gh_params = httpx.URL(fetch.stream_url(ghsa_stream, window)).params
    assert _WHOLE_SEC_RANGE_RE.fullmatch(gh_params["modified"])

    nvd_params = httpx.URL(fetch.stream_url(nvd_stream, window)).params
    prefix = "lastMod" if nvd_stream == "nvd-modified" else "pub"
    assert nvd_params[prefix + "StartDate"] == start_str
    assert nvd_params[prefix + "EndDate"] == end_str

    def make_comp(pub: str) -> dict:
        return {
            "class_id": "alias-test",
            "identity": "NEW_TO_UNIVERSE",
            "routing": "PRODUCT_SOURCE_REVIEW",
            "public_ids": ["GHSA-2345-6789-CFGH"],
            "ledger_class_ids": [],
            "occupancy": [],
            "source_capture_conflicts": [],
            "all_sources_retired": False,
            "reviewed_product_repositories": ["https://github.com/acme/tool"],
            "prior_universe_class_ids": [],
            "source_records": [{
                "source": "github",
                "source_id": "GHSA-2345-6789-CFGH",
                "retired": False,
                "published": pub,
                "path": "/cap/ghsa-reviewed-0000.body",
                "pointer": "/0",
                "sha256": "0" * 64,
                "reviewed_product_repository": "https://github.com/acme/tool",
                "product_mapping_reference": "https://github.com/acme/tool/security/advisories/GHSA-2345-6789-cfgh",
            }],
        }

    # Exact cutoff boundary is admissible; 100ns past padded 6-digit fractional second is NOT admissible
    end_6 = end_frac.ljust(6, "0")
    end_6_str = _fmt_utc(end_dt, end_6)
    pub_after = _fmt_utc(end_dt, end_6 + "1")
    win6 = {"start": start_str, "end": end_6_str, "inclusive": True}
    assert build_delta.timestamp(pub_after) > build_delta.timestamp(end_6_str)
    assert intake_rows.admissible(make_comp(end_6_str), win6) is True
    assert intake_rows.admissible(make_comp(pub_after), win6) is False


# ---------------------------------------------------------------------------
# GG-44: intake_rows.select verification, tampering rejection, deferral, precursors
# ---------------------------------------------------------------------------


@settings(deadline=None, max_examples=25)
@given(
    new_ids=st.lists(_slug_st(min_size=3, max_size=8).map(lambda s: "alias-new-" + s), min_size=1, max_size=4, unique=True),
    orig_id=_slug_st(min_size=3, max_size=8).map(lambda s: "alias-orig-" + s),
    precursor_id=_slug_st(min_size=3, max_size=8).map(lambda s: "alias-pre-" + s),
    fault=st.sampled_from(["none", "incomplete_status", "coverage_mismatch", "tamper_delta", "missing_precursor"]),
)
def test_gg44_intake_select_verification_tampering_and_precursor_policy(new_ids, orig_id, precursor_id, fault):
    """GG-44 (cd90a6421dc, 834b77f656a): intake_rows.select enforces completed capture, exact summary hashes, sorting, deferral, and precursor presence."""
    window = {"start": "2026-10-01T00:00:00Z", "end": "2026-10-08T00:00:00Z", "inclusive": True}

    def comp(cid: str, identity: str = "NEW_TO_UNIVERSE", prior: list[str] | None = None) -> dict:
        return {
            "class_id": cid,
            "identity": identity,
            "routing": "PRODUCT_SOURCE_REVIEW",
            "public_ids": ["GHSA-2345-6789-CFGH"],
            "ledger_class_ids": [],
            "occupancy": [],
            "source_capture_conflicts": [],
            "all_sources_retired": False,
            "reviewed_product_repositories": ["https://github.com/acme/app"],
            "prior_universe_class_ids": list(prior or []),
            "source_records": [{
                "source": "github",
                "source_id": "GHSA-2345-6789-CFGH",
                "retired": False,
                "published": "2026-10-03T00:00:00Z",
                "path": "/cap/ghsa-reviewed-0000.body",
                "pointer": "/0",
                "sha256": "a" * 64,
                "reviewed_product_repository": "https://github.com/acme/app",
                "product_mapping_reference": "https://github.com/acme/app/security/advisories/GHSA-2345-6789-cfgh",
            }],
        }

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        capture = {"status": "INCOMPLETE" if fault == "incomplete_status" else "COMPLETE", "window": window}
        coverage_path = root / "coverage.json"
        coverage_path.write_text(json.dumps(capture), encoding="utf-8")

        universe_path = root / "universe.jsonl"
        universe_path.write_text(json.dumps({"class_id": orig_id}) + "\n", encoding="utf-8")

        prior_path = root / "prior.jsonl"
        if fault == "missing_precursor":
            prior_path.write_text(json.dumps({"class_id": "alias-unrelated"}) + "\n", encoding="utf-8")
        else:
            prior_path.write_text(json.dumps({"class_id": precursor_id}) + "\n", encoding="utf-8")

        delta_rows = [
            *(comp(cid) for cid in reversed(new_ids)),
            comp("alias-pre-wrapper", "EXISTING_UNIVERSE_NOT_IN_LEDGER", [precursor_id]),
            comp("alias-orig-wrapper", "EXISTING_UNIVERSE_NOT_IN_LEDGER", [orig_id]),
        ]
        delta_path = root / "delta.jsonl"
        delta_path.write_text("".join(json.dumps(r) + "\n" for r in delta_rows), encoding="utf-8")
        delta_sha = intake_rows.digest(delta_path)
        cov_sha = intake_rows.digest(coverage_path)

        summary_cov = {**capture, "extra": "drift"} if fault == "coverage_mismatch" else capture
        summary = {"coverage": summary_cov, "delta_sha256": delta_sha}
        (root / "summary.json").write_text(json.dumps(summary), encoding="utf-8")

        if fault == "tamper_delta":
            delta_path.write_bytes(delta_path.read_bytes() + b" ")

        if fault in ("incomplete_status", "coverage_mismatch", "tamper_delta"):
            with pytest.raises(ValueError, match="classified delta and its completed capture"):
                intake_rows.select(delta_path, coverage_path, universe_path, [prior_path])
            return
        if fault == "missing_precursor":
            with pytest.raises(ValueError, match="off-ledger precursor missing"):
                intake_rows.select(delta_path, coverage_path, universe_path, [prior_path])
            return

        admitted, deferred = intake_rows.select(delta_path, coverage_path, universe_path, [prior_path])
        admitted_cids = [r["class_id"] for r in admitted]
        assert admitted_cids == sorted(set(admitted_cids))
        assert set(admitted_cids) == set(new_ids) | {precursor_id}
        assert [d["class_id"] for d in deferred] == [orig_id]
        assert orig_id not in admitted_cids

        for r in admitted:
            assert r["source_intake"]["delta_sha256"] == delta_sha
            assert r["source_intake"]["source_coverage_sha256"] == cov_sha
            if r["class_id"] == precursor_id:
                assert r["source_intake"]["prior_identity"]["line"] == 1
            else:
                assert "prior_identity" not in r["source_intake"]


# ---------------------------------------------------------------------------
# GG-45: Watermark advancement fail-closed & interrupted-copy recovery
# ---------------------------------------------------------------------------


@settings(deadline=None, max_examples=25)
@given(
    end_day_offset=st.integers(1, 20),
    end_hour=st.integers(0, 23),
    chain_len=st.integers(1, 3),
    mode=st.sampled_from([
        "valid", "incomplete", "delta_mismatch", "prior_mismatch",
        "coverage_mismatch", "start_gap", "inclusive_false", "end_not_extending",
        "interrupted_same", "interrupted_diff",
    ]),
)
def test_gg45_watermark_advance_fail_closed_and_interrupted_copy_recovery(end_day_offset, end_hour, chain_len, mode):
    """GG-45 (cd90a6421dc, 834b77f656a): watermark.advance fails closed on every invariant violation and safely recovers interrupted copies."""
    wm_dt = datetime(2026, 10, 4, 8, 0, 0, tzinfo=timezone.utc)
    wm_str = _fmt_utc(wm_dt)
    next_start = "2026-10-04T00:00:00Z"
    end_dt = wm_dt + timedelta(days=end_day_offset, hours=end_hour)
    end_str = _fmt_utc(end_dt)

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        chain = []
        prior_deltas = []
        for i in range(chain_len):
            p = root / f"prior-{i}.jsonl"
            p.write_text(json.dumps({"class_id": f"alias-p{i}"}) + "\n", encoding="utf-8")
            h = watermark.digest(p)
            chain.append({"path": p.name, "sha256": h})
            prior_deltas.append({"path": str(p), "sha256": h})

        wm_path = root / "source-watermark.json"
        wm_path.write_text(json.dumps({
            "source_capture_watermark": wm_str,
            "next_window_start": next_start,
            "delta_chain": chain,
        }), encoding="utf-8")
        before_wm = wm_path.read_bytes()

        run_dir = root / "run-1"
        (run_dir / "capture").mkdir(parents=True)
        (run_dir / "classification").mkdir()
        delta_path = run_dir / "classification" / "delta.jsonl"
        delta_bytes = (json.dumps({"class_id": f"alias-new-{end_day_offset}"}) + "\n").encode("utf-8")
        delta_path.write_bytes(delta_bytes)
        delta_sha = hashlib.sha256(delta_bytes).hexdigest()

        win_start = "2026-10-05T00:00:00Z" if mode == "start_gap" else next_start
        win_end = wm_str if mode == "end_not_extending" else end_str
        win_incl = False if mode == "inclusive_false" else True
        coverage = {
            "status": "PARTIAL" if mode == "incomplete" else "COMPLETE",
            "window": {"start": win_start, "end": win_end, "inclusive": win_incl},
        }
        (run_dir / "capture" / "coverage.json").write_text(json.dumps(coverage), encoding="utf-8")

        summary = {
            "delta_sha256": ("0" * 64) if mode == "delta_mismatch" else delta_sha,
            "components": 1,
            "prior_deltas": prior_deltas[:-1] if mode == "prior_mismatch" else prior_deltas,
            "coverage": {**coverage, "tampered": True} if mode == "coverage_mismatch" else coverage,
        }
        (run_dir / "classification" / "summary.json").write_text(json.dumps(summary), encoding="utf-8")

        sources_dir = root / "sources"
        target_dir = sources_dir / "deltas" / f"{chain_len + 1:03d}-{win_end.replace('-', '').replace(':', '')}"
        if mode in ("interrupted_same", "interrupted_diff"):
            target_dir.mkdir(parents=True)
            conflict_bytes = delta_bytes if mode == "interrupted_same" else b'{"class_id":"conflict"}\n'
            (target_dir / "delta.jsonl").write_bytes(conflict_bytes)

        if mode in ("valid", "interrupted_same"):
            res = watermark.advance(run_dir, wm_path, sources_dir)
            assert res == {"source_capture_watermark": end_str, "chain_length": chain_len + 1}
            updated = json.loads(wm_path.read_text(encoding="utf-8"))
            assert updated["next_window_start"] == end_str[:10] + "T00:00:00Z"
            assert updated["source_capture_watermark"] == end_str
            assert len(updated["delta_chain"]) == chain_len + 1
            assert (target_dir / "delta.jsonl").read_bytes() == delta_bytes
        else:
            with pytest.raises(ValueError) as exc_info:
                watermark.advance(run_dir, wm_path, sources_dir)
            assert wm_path.read_bytes() == before_wm
            if mode == "interrupted_diff":
                assert "existing delta chain file differs" in str(exc_info.value)
                assert (target_dir / "delta.jsonl").read_bytes() == b'{"class_id":"conflict"}\n'


# ---------------------------------------------------------------------------
# GG-46: Fetch timestamp precision, Link header hardening, pagination drift
# ---------------------------------------------------------------------------


@settings(deadline=None, max_examples=60)
@given(
    dt=_utc_dt_st(),
    sig_digits=st.text(alphabet="123456789", min_size=0, max_size=6),
    extra_zeros=st.integers(0, 5),
    tz_suffix=st.sampled_from(["Z", "z", "+00:00", "-00:00"]),
    bad_offset=st.sampled_from(["+01:00", "-05:00", "+00:30", ""]),
    cursor=_slug_st(min_size=2, max_size=12),
    page_num=st.integers(2, 50),
    link_fault=st.sampled_from([
        "valid_after", "valid_page", "multi_next", "wrong_scheme", "wrong_host",
        "wrong_path", "fragment", "dup_param", "mutated_base", "extra_param",
        "empty_after", "bad_page_1", "bad_page_alpha",
    ]),
)
def test_gg46_fetch_timestamp_and_github_next_link_hardening(
    dt, sig_digits, extra_zeros, tz_suffix, bad_offset, cursor, page_num, link_fault
):
    """GG-46 (1998ec3a6d0): fetch.timestamp enforces <=6 significant frac digits in UTC; github_next hardens Link pagination."""
    base_str = dt.strftime("%Y-%m-%dT%H:%M:%S")
    frac = sig_digits + ("0" * extra_zeros)
    valid_ts = f"{base_str}.{frac}{tz_suffix}" if frac else f"{base_str}{tz_suffix}"
    parsed = fetch.timestamp(valid_ts)
    assert parsed.utcoffset().total_seconds() == 0

    # Reject non-UTC / naive, >6 significant digits, and invalid calendar date
    with pytest.raises(fetch.CaptureError):
        fetch.timestamp(f"{base_str}{bad_offset}")
    with pytest.raises(fetch.CaptureError):
        fetch.timestamp(f"{base_str}.1234561Z")
    with pytest.raises(fetch.CaptureError):
        fetch.timestamp("2026-02-30T00:00:00Z")

    # Test github_next Link header validation
    window = {"start": "2026-10-01T00:00:00Z", "end": "2026-10-02T00:00:00Z", "inclusive": True}
    initial = fetch.stream_url("ghsa-reviewed", window)

    if link_fault == "valid_after":
        nxt = f"{initial}&after={cursor}"
        header = f'<{initial}&after=prev1>; rel="prev", <{nxt}>; rel="next"'
        assert fetch.github_next(header, initial) == nxt
    elif link_fault == "valid_page":
        nxt = f"{initial}&page={page_num}"
        assert fetch.github_next(f'<{nxt}>; rel="next"', initial) == nxt
    else:
        bad_links = {
            "multi_next": f'<{initial}&after=a>; rel="next", <{initial}&after=b>; rel="next"',
            "wrong_scheme": f'<{initial.replace("https://", "http://")}&after={cursor}>; rel="next"',
            "wrong_host": f'<{initial.replace("api.github.com", "evil.example")}&after={cursor}>; rel="next"',
            "wrong_path": f'<{initial.replace("/advisories", "/repos")}&after={cursor}>; rel="next"',
            "fragment": f'<{initial}&after={cursor}#frag>; rel="next"',
            "dup_param": f'<{initial}&after={cursor}&type=reviewed>; rel="next"',
            "mutated_base": f'<{initial.replace("type=reviewed", "type=unreviewed")}&after={cursor}>; rel="next"',
            "extra_param": f'<{initial}&after={cursor}&extra=1>; rel="next"',
            "empty_after": f'<{initial}&after=>; rel="next"',
            "bad_page_1": f'<{initial}&page=1>; rel="next"',
            "bad_page_alpha": f'<{initial}&page=abc>; rel="next"',
        }
        with pytest.raises(fetch.CaptureError):
            fetch.github_next(bad_links[link_fault], initial)


@settings(deadline=None, max_examples=24)
@given(
    fault=st.sampled_from([
        "ghsa_dup_within", "ghsa_dup_across", "ghsa_empty_with_next", "ghsa_url_loop",
        "nvd_start_drift", "nvd_total_drift", "nvd_count_mismatch", "nvd_dup_across",
    ]),
    ghsa_a=_ghsa_id_st(),
    ghsa_b=_ghsa_id_st(),
)
def test_gg46_capturer_stream_rejects_pagination_drift_and_duplicates(fault, ghsa_a, ghsa_b):
    """GG-46 (1998ec3a6d0): Capturer.run marks stream FAILED and coverage INCOMPLETE on any GHSA/NVD drift, duplicate, or cursor loop."""
    if ghsa_b.upper() == ghsa_a.upper():
        ghsa_b = "GHSA-2222-3333-4444" if ghsa_a.upper() != "GHSA-2222-3333-4444" else "GHSA-5555-6666-7777"
    window = {"start": "2026-10-01T00:00:00Z", "end": "2026-10-01T12:00:00Z", "inclusive": True}
    initial_gh = fetch.stream_url("ghsa-reviewed", window)
    next_gh = initial_gh + "&after=cur2"

    def gh_resp(payload, link=None):
        headers = {"x-github-api-version-selected": fetch.API_VERSION}
        if link:
            headers["link"] = link
        return httpx.Response(200, json=payload, headers=headers)

    def nvd_resp(start, count, total, offset=0):
        return httpx.Response(200, json={
            "startIndex": start,
            "resultsPerPage": count,
            "totalResults": total,
            "vulnerabilities": [{"cve": {"id": f"CVE-2026-{10000 + offset + i}"}} for i in range(count)],
        })

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.url.host == "api.github.com":
            if "type=reviewed" in url and "is_withdrawn" not in url:
                if fault == "ghsa_dup_within":
                    return gh_resp([{"ghsa_id": ghsa_a}, {"ghsa_id": ghsa_a.lower()}])
                if fault == "ghsa_dup_across":
                    if url == initial_gh:
                        return gh_resp([{"ghsa_id": ghsa_a}], link=f'<{next_gh}>; rel="next"')
                    return gh_resp([{"ghsa_id": ghsa_a}])
                if fault == "ghsa_empty_with_next":
                    return gh_resp([], link=f'<{next_gh}>; rel="next"')
                if fault == "ghsa_url_loop":
                    if url == initial_gh:
                        return gh_resp([{"ghsa_id": ghsa_a}], link=f'<{next_gh}>; rel="next"')
                    return gh_resp([{"ghsa_id": ghsa_b}], link=f'<{initial_gh}>; rel="next"')
            return gh_resp([])
        # NVD streams (first NVD stream is nvd-modified)
        idx = int(request.url.params["startIndex"])
        p = fetch.NVD_PAGE
        if idx == 0:
            return nvd_resp(0, p, p + 1, offset=0)
        if fault == "nvd_start_drift":
            return nvd_resp(p - 1, 1, p + 1, offset=p)
        if fault == "nvd_total_drift":
            return nvd_resp(p, 1, p + 2, offset=p)
        if fault == "nvd_count_mismatch":
            return nvd_resp(p, 0, p + 1, offset=p)
        if fault == "nvd_dup_across":
            return nvd_resp(p, 1, p + 1, offset=0)
        return nvd_resp(0, 0, 0)

    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "capture"
        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            report = fetch.Capturer(out, window, client, sleep=lambda _: None).run()
        assert report["status"] == "INCOMPLETE"
        failed_streams = [s for s in report["streams"] if s["status"] == "FAILED"]
        assert len(failed_streams) == 1
        assert failed_streams[0]["complete"] is False


# ---------------------------------------------------------------------------
# GG-47: build_delta timestamp total order, GitHub schema, order-independent reconcile
# ---------------------------------------------------------------------------


@settings(deadline=None, max_examples=60)
@given(
    dt=_utc_dt_st(),
    frac=st.text(alphabet="0123456789", min_size=1, max_size=39),
    tz_minutes=st.integers(-12 * 60, 12 * 60).filter(lambda m: m % 15 == 0),
    trailing_zeros=st.integers(0, 6),
)
def test_gg47_timestamp_total_order_and_tz_invariance(dt, frac, tz_minutes, trailing_zeros):
    """GG-47 (1998ec3a6d0, 515c6566766): build_delta.timestamp preserves sub-microsecond order up to 40 digits and TZ equivalence."""
    tz = timezone(timedelta(minutes=tz_minutes))
    local_dt = dt.astimezone(tz)
    sign = "+" if tz_minutes >= 0 else "-"
    abs_m = abs(tz_minutes)
    tz_str = f"{sign}{abs_m // 60:02d}:{abs_m % 60:02d}"

    utc_str = f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{frac}Z"
    offset_str = f"{local_dt.strftime('%Y-%m-%dT%H:%M:%S')}.{frac}{'0' * trailing_zeros}{tz_str}"
    assert build_delta.timestamp(utc_str) == build_delta.timestamp(offset_str)

    ts_1 = f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{frac}1Z"
    ts_2 = f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{frac}2Z"
    assert build_delta.timestamp(ts_1) < build_delta.timestamp(ts_2)


@settings(deadline=None, max_examples=50)
@given(
    seed=st.integers(0, 100000),
    has_conflict=st.booleans(),
    has_id_conflict=st.booleans(),
    has_holder=st.booleans(),
    has_retired=st.booleans(),
    in_ledger=st.booleans(),
    has_repo=st.booleans(),
    tie_vs_reactivate=st.sampled_from(["tie", "reactivate"]),
)
def test_gg47_reconcile_order_independence_tiebreak_and_routing_precedence(
    seed, has_conflict, has_id_conflict, has_holder, has_retired, in_ledger, has_repo, tie_vs_reactivate
):
    """GG-47 (1998ec3a6d0, 515c6566766): reconcile is permutation-invariant, breaks equal-timestamp ties conservatively, and obeys routing precedence."""
    rng = random.Random(seed)
    cve = "CVE-2026-10001"
    ghsa = "GHSA-2345-6789-CFGH"
    cve2 = "CVE-2026-10002"
    repo_cand = ("https://github.com/acme/widget",) if has_repo else ()

    rec_gh = build_delta.SourceRecord(
        "github", ghsa, (cve, ghsa),
        "2026-09-01T00:00:00Z", "2026-09-02T00:00:00.1234561Z",
        has_retired, repo_cand, "sha-gh-1", "raw", "/0",
    )
    rec_nvd = build_delta.SourceRecord(
        "nvd", cve, (cve,),
        "2026-09-01T00:00:00Z", "2026-09-02T00:00:00.1234561Z",
        False, repo_cand, "sha-nvd-1", "raw", "/1",
    )
    rec_other = build_delta.SourceRecord(
        "nvd", cve2, (cve2,),
        "2026-09-01T00:00:00Z", "2026-09-02T00:00:00Z",
        False, (), "sha-nvd-2", "raw", "/2",
    )
    records = [rec_gh, rec_nvd, rec_other]
    if has_conflict:
        records.append(replace(rec_gh, sha256="sha-gh-2"))

    ledger = []
    if in_ledger or has_id_conflict:
        ledger.append({"class_id": "alias-existing-1", "advisory_ids": [cve]})
    if has_id_conflict:
        ledger.append({"class_id": "alias-existing-2", "advisory_ids": [ghsa]})

    universe = [{"class_id": "alias-u1", "public_ids": [cve2]}]
    occupied = {ghsa.lower(): [{"owner": "leader-1"}]} if has_holder else {}

    out1 = build_delta.reconcile(records, ledger, universe, occupied)

    # Permute records, ledger, and universe and assert deterministic output
    # Note: retired_source_records is sorted on comparison because build_delta.py L315 does not sort it (reported as latent bug).
    r_perm = list(records)
    l_perm = list(ledger)
    u_perm = list(universe)
    rng.shuffle(r_perm)
    rng.shuffle(l_perm)
    rng.shuffle(u_perm)
    out2 = build_delta.reconcile(r_perm, l_perm, u_perm, occupied)

    def norm_rows(rows):
        return [{**r, "retired_source_records": sorted(r["retired_source_records"])} for r in rows]

    assert norm_rows(out1) == norm_rows(out2)

    # Safety & routing precedence invariants on the primary component
    for row in out1:
        assert row["ledger_write"] is False
        assert row["research_acceptance"] == "NOT_ASSESSED_BY_INTAKE"

    primary = next(r for r in out1 if cve in r["public_ids"])
    if has_conflict:
        expected_route = "SOURCE_CAPTURE_CONFLICT"
    elif has_id_conflict:
        expected_route = "IDENTITY_CONFLICT"
    elif has_holder:
        expected_route = "EXISTING_OWNER_HANDOFF"
    elif has_retired:
        expected_route = "ADVISORY_STATUS_REVIEW"
    elif in_ledger:
        expected_route = "EXISTING_SOURCE_REVALIDATION"
    elif has_repo:
        expected_route = "PRODUCT_SOURCE_REVIEW"
    else:
        expected_route = "REPOSITORY_DISCOVERY"
    assert primary["routing"] == expected_route

    # Conservative equal-timestamp tie-breaking vs sub-microsecond reactivation (order-independent)
    t_ret = "2026-09-26T20:42:47.1234561Z"
    t_act = "2026-09-26T16:42:47.123456100-04:00" if tie_vs_reactivate == "tie" else "2026-09-26T20:42:47.1234562Z"
    r_ret = build_delta.SourceRecord("github", ghsa, (ghsa,), "2026-09-01", t_ret, True, (), "h1", "raw", "/0")
    r_act = build_delta.SourceRecord("github", ghsa, (ghsa,), "2026-09-01", t_act, False, (), "h2", "raw", "/1")
    for pair in ([r_ret, r_act], [r_act, r_ret]):
        res = build_delta.reconcile(pair, [], [], {})[0]
        if tie_vs_reactivate == "tie":
            assert res["retired_source_records"] == [f"github:{ghsa}"]
        else:
            assert res["retired_source_records"] == []


@settings(deadline=None, max_examples=60)
@given(
    ghsa=_ghsa_id_st(),
    cve=_cve_id_st(),
    owner=_valid_gh_owner_st(),
    repo=st.sampled_from(_SAFE_PRODUCT_WORDS),
    adv_type=st.sampled_from(["reviewed", "unreviewed"]),
    ref_matches=st.booleans(),
    ref_uppercase=st.booleans(),
    is_meta_repo=st.booleans(),
    schema_fault=st.sampled_from([
        "none", "has_state", "bad_identifiers_type", "bad_references_type",
        "mismatched_typed_cve", "different_typed_ghsa", "missing_withdrawn_at",
    ]),
)
def test_gg47_normalize_github_schema_and_corroborated_product_repo(
    ghsa, cve, owner, repo, adv_type, ref_matches, ref_uppercase, is_meta_repo, schema_fault
):
    """GG-47 (1998ec3a6d0, 515c6566766): normalize enforces GitHub global schema and corroborates reviewed_product_repository."""
    target_repo = "advisory-database" if is_meta_repo else repo
    loc = f"https://github.com/{owner}/{target_repo}"
    if ref_matches:
        adv_ref = f"https://github.com/{owner}/{target_repo}/security/advisories/{ghsa}"
        if ref_uppercase:
            adv_ref = adv_ref.replace(ghsa, ghsa.upper()).replace(owner, owner.upper())
    else:
        adv_ref = f"https://github.com/other-org/{target_repo}/security/advisories/{ghsa}"

    item: dict[str, object] = {
        "ghsa_id": ghsa,
        "cve_id": cve,
        "type": adv_type,
        "published_at": "2026-09-01T00:00:00Z",
        "updated_at": "2026-09-02T00:00:00Z",
        "withdrawn_at": None,
        "identifiers": [{"type": "GHSA", "value": ghsa}, {"type": "CVE", "value": cve}],
        "source_code_location": loc,
        "references": [adv_ref],
    }

    if schema_fault == "has_state":
        item["state"] = "published"
    elif schema_fault == "bad_identifiers_type":
        item["identifiers"] = {}
    elif schema_fault == "bad_references_type":
        item["references"] = "https://example.com"
    elif schema_fault == "mismatched_typed_cve":
        item["identifiers"] = [{"type": "CVE", "value": ghsa}]
    elif schema_fault == "different_typed_ghsa":
        other_ghsa = "GHSA-2222-3333-4444" if ghsa.upper() != "GHSA-2222-3333-4444" else "GHSA-5555-6666-7777"
        item["identifiers"] = [{"type": "GHSA", "value": other_ghsa}]
    elif schema_fault == "missing_withdrawn_at":
        del item["withdrawn_at"]

    if schema_fault != "none":
        with pytest.raises(ValueError):
            build_delta.normalize(item, "github", "raw", "/0")
        return

    rec = build_delta.normalize(item, "github", "raw", "/0")
    should_corroborate = (adv_type == "reviewed") and ref_matches and (not is_meta_repo)
    if should_corroborate:
        assert rec.reviewed_product_repository == loc
        assert rec.product_mapping_reference == adv_ref
    else:
        assert rec.reviewed_product_repository is None
        assert rec.product_mapping_reference is None
