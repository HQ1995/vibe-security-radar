#!/usr/bin/env python3
"""Deterministic multi-source advisory lifecycle normalizer & artifact extractor.

Supports all four official advisory schemas retained in Radar case packets:
1. GitHub Global Advisory REST (`/advisories/{ghsa_id}`)
2. GitHub Repository Advisory REST (`/repos/{owner}/{repo}/security-advisories/{ghsa_id}`)
3. CVE Record v5 / CNA JSON (`https://cveawg.mitre.org/api/cve/{cve_id}`)
4. NVD 2.0 REST JSON (`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}`)

Also performs deterministic packet-level alias reconciliation, withdrawal rationale
classification (`claim_refuted` vs `identifier_only` vs `undetermined`), post-cutoff
revision detection, and primary commit/PR/version/CWE extraction.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Literal

EndpointKind = Literal["global", "repo"]
STATES = ("ACTIVE", "WITHDRAWN", "REJECTED", "DUPLICATE", "UNKNOWN")
DEAD_STATES = frozenset({"WITHDRAWN", "REJECTED", "DUPLICATE"})
REPO_STATE_MAP = {
    "published": "ACTIVE",
    "withdrawn": "WITHDRAWN",
    "draft": "UNKNOWN",
    "triage": "UNKNOWN",
    "closed": "UNKNOWN",
}
NVD_ACTIVE_STATUSES = frozenset({
    "analyzed",
    "modified",
    "awaiting analysis",
    "undergoing analysis",
    "received",
    "deferred",
})

OFFICIAL_ID_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b", re.I)
COMMIT_URL_RE = re.compile(
    r"https?://(?:github\.com|gitlab\.com)/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/(?:commit|commits)/([0-9a-f]{7,40})\b",
    re.I,
)
KERNEL_COMMIT_URL_RE = re.compile(
    r"https?://git\.kernel\.org/[^\s\"'<>]*\b(?:id=|c/)([0-9a-f]{12,40})\b",
    re.I,
)
PR_URL_RE = re.compile(
    r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/pull/(\d+)\b",
    re.I,
)
GHSA_REPO_URL_RE = re.compile(
    r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/security/advisories/(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})\b",
    re.I,
)
CWE_RE = re.compile(r"\bCWE-\d+\b", re.I)

_DUPLICATE_REASON_RE = re.compile(
    r"(?i)\b(?:duplicate\s+of|duplicated?\s+by|superseded\s+by|replaced\s+by|redundant|"
    r"already\s+tracked\s+(?:as|under|by)|merged\s+into|unused\s+reservation|not\s+used|"
    r"withdrawn\s+by\s+its\s+cna|reserved\s+but\s+not\s+used|split\s+into)\b"
)
_REFUTED_REASON_RE = re.compile(
    r"(?i)\b(?:not\s+a\s+(?:security\s+)?vulnerability|not\s+a\s+security\s+(?:issue|flaw|bug)|"
    r"false\s+positive|working\s+as\s+(?:intended|designed)|intended\s+behavior|expected\s+behavior|"
    r"cannot\s+be\s+reproduced|invalid\s+(?:report|vulnerability|claim)|does\s+not\s+affect|"
    r"misattributed|no\s+security\s+impact|security\s+boundary\s+not\s+crossed)\b"
)


def _valid_iso_datetime(value: object) -> bool:
    if not isinstance(value, str) or not value.strip() or "T" not in value:
        return False
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _parse_iso(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def classify_withdrawal_reason(reason_text: str, replaced_by: list[str] | None = None, *, self_id: str | None = None) -> dict:
    """Classify a retired/rejected/withdrawn advisory's rationale into the withdrawal_review vocabulary."""
    text = (reason_text or "").strip()
    self_upper = (self_id or "").upper()
    found_ids = {m.group(0).upper() for m in OFFICIAL_ID_RE.finditer(text)}
    for item in replaced_by or []:
        if isinstance(item, str) and OFFICIAL_ID_RE.fullmatch(item.strip()):
            found_ids.add(item.strip().upper())
    found_ids.discard(self_upper)
    replacements = sorted(found_ids)

    is_dup = bool(replacements) or bool(_DUPLICATE_REASON_RE.search(text))
    is_refuted = bool(_REFUTED_REASON_RE.search(text))

    if is_refuted and not is_dup:
        return {"assessment": "claim_refuted", "state_hint": "REJECTED", "replaced_by": replacements}
    if is_dup:
        return {"assessment": "identifier_only", "state_hint": "DUPLICATE" if replacements else "REJECTED", "replaced_by": replacements}
    return {"assessment": "undetermined", "state_hint": "REJECTED", "replaced_by": replacements}


def normalize_github_advisory(
    payload: object,
    *,
    endpoint: EndpointKind,
    expected_id: str | None = None,
) -> dict:
    """Normalize a GitHub global or repository advisory REST object to the fixed disposition vocabulary.

    Returns {"state": ..., "id": ..., "endpoint": ..., "raw_state": ..., "reason": ...}.
    """
    if endpoint not in ("global", "repo"):
        raise ValueError("endpoint must be 'global' or 'repo'")
    if not isinstance(payload, dict):
        return {"state": "UNKNOWN", "id": expected_id, "endpoint": endpoint, "reason": "payload is not an object"}

    observed_id = payload.get("ghsa_id")
    if not isinstance(observed_id, str) or not observed_id.strip():
        return {"state": "UNKNOWN", "id": expected_id, "endpoint": endpoint, "reason": "missing ghsa_id"}
    if expected_id and observed_id.strip().upper() != expected_id.strip().upper():
        return {
            "state": "UNKNOWN",
            "id": observed_id.upper(),
            "endpoint": endpoint,
            "reason": f"ghsa_id {observed_id!r} does not match expected {expected_id!r}",
        }

    norm_id = observed_id.strip().upper()

    if endpoint == "global":
        # Global REST has no `state` property: require valid non-null `published_at` and present `withdrawn_at`.
        published_at = payload.get("published_at")
        if not _valid_iso_datetime(published_at):
            return {
                "state": "UNKNOWN",
                "id": norm_id,
                "endpoint": endpoint,
                "reason": "global advisory lacks a valid non-null published_at timestamp",
            }
        if "withdrawn_at" not in payload:
            return {
                "state": "UNKNOWN",
                "id": norm_id,
                "endpoint": endpoint,
                "reason": "global advisory omits withdrawn_at",
            }
        withdrawn_at = payload["withdrawn_at"]
        if withdrawn_at is None:
            return {
                "state": "ACTIVE",
                "id": norm_id,
                "endpoint": endpoint,
                "published_at": published_at,
                "updated_at": payload.get("updated_at"),
                "withdrawn_at": None,
            }
        if _valid_iso_datetime(withdrawn_at):
            desc = " ".join(filter(None, [str(payload.get("summary") or ""), str(payload.get("description") or "")]))
            rationale = classify_withdrawal_reason(desc, self_id=norm_id)
            return {
                "state": "WITHDRAWN",
                "id": norm_id,
                "endpoint": endpoint,
                "published_at": published_at,
                "updated_at": payload.get("updated_at"),
                "withdrawn_at": withdrawn_at,
                "withdrawal_assessment": rationale["assessment"],
                "replaced_by": rationale["replaced_by"],
            }
        return {
            "state": "UNKNOWN",
            "id": norm_id,
            "endpoint": endpoint,
            "reason": "global advisory has malformed withdrawn_at",
        }

    # Repository REST uses explicit `state`; timestamps may be null.
    raw_state = payload.get("state")
    if not isinstance(raw_state, str) or raw_state.lower() not in REPO_STATE_MAP:
        return {
            "state": "UNKNOWN",
            "id": norm_id,
            "endpoint": endpoint,
            "raw_state": raw_state,
            "reason": "repository advisory has absent or unrecognized state",
        }
    mapped = REPO_STATE_MAP[raw_state.lower()]
    result: dict = {
        "state": mapped,
        "id": norm_id,
        "endpoint": endpoint,
        "raw_state": raw_state.lower(),
        "published_at": payload.get("published_at"),
        "updated_at": payload.get("updated_at"),
        "withdrawn_at": payload.get("withdrawn_at"),
    }
    if mapped == "WITHDRAWN":
        desc = " ".join(filter(None, [str(payload.get("summary") or ""), str(payload.get("description") or "")]))
        rationale = classify_withdrawal_reason(desc, self_id=norm_id)
        result["withdrawal_assessment"] = rationale["assessment"]
        result["replaced_by"] = rationale["replaced_by"]
    if mapped == "UNKNOWN":
        result["reason"] = f"repository advisory state {raw_state.lower()!r} stays UNKNOWN in case vocabulary"
    return result


def normalize_cve_cna(payload: object, *, expected_id: str | None = None) -> dict:
    """Normalize a CVE Record v5 (CNA / cveawg.mitre.org) JSON payload."""
    if not isinstance(payload, dict):
        return {"state": "UNKNOWN", "id": expected_id, "endpoint": "cve_cna", "reason": "payload is not an object"}
    meta = payload.get("cveMetadata")
    if not isinstance(meta, dict):
        return {"state": "UNKNOWN", "id": expected_id, "endpoint": "cve_cna", "reason": "missing cveMetadata"}
    observed_id = meta.get("cveId")
    if not isinstance(observed_id, str) or not observed_id.strip():
        return {"state": "UNKNOWN", "id": expected_id, "endpoint": "cve_cna", "reason": "missing cveId"}
    norm_id = observed_id.strip().upper()
    if expected_id and norm_id != expected_id.strip().upper():
        return {
            "state": "UNKNOWN",
            "id": norm_id,
            "endpoint": "cve_cna",
            "reason": f"cveId {observed_id!r} does not match expected {expected_id!r}",
        }

    raw_state = str(meta.get("state") or "").strip().upper()
    cna = (payload.get("containers") or {}).get("cna") if isinstance(payload.get("containers"), dict) else {}
    cna = cna if isinstance(cna, dict) else {}
    provider = (cna.get("providerMetadata") or {}).get("shortName") if isinstance(cna.get("providerMetadata"), dict) else None
    tags = [str(t).lower() for t in (cna.get("tags") or []) if isinstance(t, str)]

    base = {
        "id": norm_id,
        "endpoint": "cve_cna",
        "raw_state": raw_state or None,
        "issuer": provider,
        "published_at": meta.get("datePublished"),
        "updated_at": meta.get("dateUpdated"),
        "rejected_at": meta.get("dateRejected"),
        "disputed": "disputed" in tags,
    }

    if raw_state == "PUBLISHED":
        return {"state": "ACTIVE", **base}

    if raw_state == "REJECTED":
        reasons = [
            str(item.get("value") or "").strip()
            for item in (cna.get("rejectedReasons") or [])
            if isinstance(item, dict) and str(item.get("value") or "").strip()
        ]
        reason_text = " ".join(reasons)
        replaced_raw = [str(x).strip() for x in (cna.get("replacedBy") or []) if isinstance(x, str) and x.strip()]
        rationale = classify_withdrawal_reason(reason_text, replaced_raw, self_id=norm_id)
        return {
            "state": rationale["state_hint"],
            **base,
            "rejected_reasons": reasons,
            "replaced_by": rationale["replaced_by"],
            "withdrawal_assessment": rationale["assessment"],
        }

    return {"state": "UNKNOWN", **base, "reason": f"unrecognized CNA state {raw_state!r}"}


def normalize_nvd_cve(payload: object, *, expected_id: str | None = None) -> dict:
    """Normalize an NVD 2.0 REST API CVE response JSON payload."""
    if not isinstance(payload, dict):
        return {"state": "UNKNOWN", "id": expected_id, "endpoint": "nvd", "reason": "payload is not an object"}
    cve = None
    if isinstance(payload.get("vulnerabilities"), list):
        for entry in payload["vulnerabilities"]:
            cand = entry.get("cve") if isinstance(entry, dict) else None
            if isinstance(cand, dict):
                if not expected_id or str(cand.get("id") or "").upper() == expected_id.strip().upper():
                    cve = cand
                    break
        if cve is None and payload["vulnerabilities"]:
            first = payload["vulnerabilities"][0]
            cve = first.get("cve") if isinstance(first, dict) else None
    elif "id" in payload and "vulnStatus" in payload:
        cve = payload

    if not isinstance(cve, dict):
        return {"state": "UNKNOWN", "id": expected_id, "endpoint": "nvd", "reason": "no CVE object found in NVD response"}

    observed_id = str(cve.get("id") or "").strip().upper()
    if not observed_id:
        return {"state": "UNKNOWN", "id": expected_id, "endpoint": "nvd", "reason": "missing CVE id"}
    if expected_id and observed_id != expected_id.strip().upper():
        return {
            "state": "UNKNOWN",
            "id": observed_id,
            "endpoint": "nvd",
            "reason": f"NVD id {observed_id!r} does not match expected {expected_id!r}",
        }

    raw_status = str(cve.get("vulnStatus") or "").strip()
    status_l = raw_status.lower()
    tag_values = {
        str(t).lower()
        for entry in (cve.get("cveTags") or [])
        if isinstance(entry, dict)
        for t in (entry.get("tags") or [])
    }
    base = {
        "id": observed_id,
        "endpoint": "nvd",
        "raw_state": raw_status or None,
        "published_at": cve.get("published"),
        "updated_at": cve.get("lastModified"),
        "disputed": "disputed" in tag_values,
        "cve_tags": sorted(tag_values),
    }

    if status_l in NVD_ACTIVE_STATUSES:
        return {"state": "ACTIVE", **base}
    if status_l == "rejected":
        descs = [
            str(d.get("value") or "").strip()
            for d in (cve.get("descriptions") or [])
            if isinstance(d, dict) and str(d.get("value") or "").strip()
        ]
        reason_text = " ".join(descs)
        rationale = classify_withdrawal_reason(reason_text, self_id=observed_id)
        return {
            "state": rationale["state_hint"],
            **base,
            "rejected_reasons": descs,
            "replaced_by": rationale["replaced_by"],
            "withdrawal_assessment": rationale["assessment"],
        }
    return {"state": "UNKNOWN", **base, "reason": f"unrecognized NVD vulnStatus {raw_status!r}"}


def _collect_strings(obj: object, out: list[str]) -> None:
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            _collect_strings(item, out)
    elif isinstance(obj, dict):
        for val in obj.values():
            _collect_strings(val, out)


def extract_advisory_artifacts(payload: object) -> dict:
    """Deterministically extract commit SHAs, PRs, repo slugs, versions, CWEs, and linked IDs from any advisory JSON."""
    if not isinstance(payload, dict):
        return {
            "commit_refs": [],
            "pr_refs": [],
            "linked_ghsa_repos": [],
            "official_ids": [],
            "cwes": [],
            "affected_versions": [],
            "fixed_versions": [],
            "source_code_locations": [],
        }

    texts: list[str] = []
    _collect_strings(payload, texts)
    joined = "\n".join(texts)

    commits_seen: dict[tuple[str, str], dict] = {}
    for repo_slug, sha in COMMIT_URL_RE.findall(joined):
        key = (repo_slug.lower(), sha.lower())
        commits_seen[key] = {"repo": repo_slug, "sha": sha.lower()}
    for sha in KERNEL_COMMIT_URL_RE.findall(joined):
        key = ("git.kernel.org/pub/scm/linux/kernel/git/stable/linux", sha.lower())
        commits_seen[key] = {"repo": key[0], "sha": sha.lower()}

    prs_seen: dict[tuple[str, int], dict] = {}
    for repo_slug, num in PR_URL_RE.findall(joined):
        key = (repo_slug.lower(), int(num))
        prs_seen[key] = {"repo": repo_slug, "number": int(num)}

    linked_ghsas: dict[tuple[str, str], dict] = {}
    for repo_slug, ghsa in GHSA_REPO_URL_RE.findall(joined):
        key = (repo_slug.lower(), ghsa.upper())
        linked_ghsas[key] = {"repo": repo_slug, "ghsa_id": ghsa.upper()}

    official_ids = sorted({m.group(0).upper() for m in OFFICIAL_ID_RE.finditer(joined)})
    cwes = sorted({m.group(0).upper() for m in CWE_RE.finditer(joined)})

    affected: list[str] = []
    fixed: list[str] = []
    sources: list[str] = []
    if isinstance(payload.get("source_code_location"), str) and payload["source_code_location"].strip():
        sources.append(payload["source_code_location"].strip())

    # GitHub advisory vulnerabilities[]
    for vuln in payload.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        if isinstance(vuln.get("vulnerable_version_range"), str) and vuln["vulnerable_version_range"].strip():
            affected.append(vuln["vulnerable_version_range"].strip())
        fp = vuln.get("first_patched_version")
        if isinstance(fp, str) and fp.strip():
            fixed.append(fp.strip())
        elif isinstance(fp, dict) and isinstance(fp.get("identifier"), str) and fp["identifier"].strip():
            fixed.append(fp["identifier"].strip())
        if isinstance(vuln.get("patched_versions"), str) and vuln["patched_versions"].strip():
            fixed.append(vuln["patched_versions"].strip())

    # CVE CNA v5 containers.cna.affected[]
    cna = (payload.get("containers") or {}).get("cna") if isinstance(payload.get("containers"), dict) else None
    if isinstance(cna, dict):
        for item in cna.get("affected") or []:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("repo"), str) and item["repo"].strip():
                sources.append(item["repo"].strip())
            for ver in item.get("versions") or []:
                if not isinstance(ver, dict):
                    continue
                status = str(ver.get("status") or "").lower()
                v = str(ver.get("version") or "").strip()
                lt = str(ver.get("lessThan") or "").strip()
                lte = str(ver.get("lessThanOrEqual") or "").strip()
                if status == "affected":
                    if lt:
                        affected.append(f">={v}, <{lt}" if v and v not in ("0", "unspecified") else f"<{lt}")
                        fixed.append(lt)
                    elif lte:
                        affected.append(f">={v}, <={lte}" if v and v not in ("0", "unspecified") else f"<={lte}")
                    elif v:
                        affected.append(v)
                elif status == "unaffected" and v:
                    fixed.append(v)

    return {
        "commit_refs": list(commits_seen.values()),
        "pr_refs": list(prs_seen.values()),
        "linked_ghsa_repos": list(linked_ghsas.values()),
        "official_ids": official_ids,
        "cwes": cwes,
        "affected_versions": list(dict.fromkeys(affected)),
        "fixed_versions": list(dict.fromkeys(fixed)),
        "source_code_locations": list(dict.fromkeys(sources)),
    }


def normalize_advisory_auto(payload: object, *, filename: str = "", expected_id: str | None = None) -> dict:
    """Auto-detect advisory JSON schema (CVE CNA v5, NVD 2.0, GHSA repo REST, GHSA global REST) and normalize."""
    if not isinstance(payload, dict):
        return {"state": "UNKNOWN", "id": expected_id, "endpoint": "unknown", "reason": "payload is not an object"}
    if "cveMetadata" in payload:
        return normalize_cve_cna(payload, expected_id=expected_id)
    if "vulnerabilities" in payload and ("resultsPerPage" in payload or (
        isinstance(payload["vulnerabilities"], list)
        and any(isinstance(v, dict) and "cve" in v for v in payload["vulnerabilities"])
    )):
        return normalize_nvd_cve(payload, expected_id=expected_id)
    if "vulnStatus" in payload and "id" in payload:
        return normalize_nvd_cve(payload, expected_id=expected_id)
    if "ghsa_id" in payload:
        endpoint: EndpointKind = "repo" if (filename.endswith("-repository.json") or "state" in payload) else "global"
        return normalize_github_advisory(payload, endpoint=endpoint, expected_id=expected_id)
    return {"state": "UNKNOWN", "id": expected_id, "endpoint": "unknown", "reason": "unrecognized advisory JSON schema"}


def reconcile_advisory_packet(inputs_dir: Path, advisory_ids: list[str], cutoff: str | None = None) -> dict:
    """Deterministically normalize and reconcile an entire prepared case `inputs/` directory.

    Verifies SHA-256 receipts against SOURCES.json, normalizes all retained advisories,
    computes consensus alias states, detects post-cutoff revisions, separates identifier-only
    retirements from refuted claims, and aggregates extracted commit/PR/version/CWE artifacts.
    """
    inputs_dir = Path(inputs_dir)
    sources_path = inputs_dir / "SOURCES.json"
    if not sources_path.is_file():
        return {"ok": False, "error": "missing SOURCES.json", "aliases": [], "advisory_disposition": "UNKNOWN"}

    index = json.loads(sources_path.read_text(encoding="utf-8"))
    cutoff_str = cutoff or index.get("cutoff")
    cutoff_dt = _parse_iso(cutoff_str)
    assigned_upper = [a.upper() for a in advisory_ids]

    per_alias_obs: dict[str, list[dict]] = {aid: [] for aid in assigned_upper}
    receipts: list[dict] = []
    revisions_after_cutoff: dict[str, str] = {}
    commit_refs: dict[tuple[str, str], dict] = {}
    pr_refs: dict[tuple[str, int], dict] = {}
    linked_ghsa_repos: dict[tuple[str, str], dict] = {}
    cwes: set[str] = set()
    affected_versions: list[str] = []
    fixed_versions: list[str] = []
    source_locations: list[str] = []
    integrity_errors: list[str] = []

    for item in index.get("sources") or []:
        if not item.get("retained") or not item.get("file"):
            continue
        fname = item["file"]
        fpath = inputs_dir / fname
        if not fpath.is_file():
            integrity_errors.append(f"missing retained file {fname}")
            continue
        data = fpath.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        if item.get("sha256") and sha != item["sha256"]:
            integrity_errors.append(f"checksum mismatch on {fname}")
            continue
        try:
            payload = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            integrity_errors.append(f"invalid JSON in {fname}: {exc}")
            continue

        expected_id = str(item.get("id") or "").upper() or None
        norm = normalize_advisory_auto(payload, filename=fname, expected_id=expected_id)
        norm["file"] = fname
        norm["sha256"] = sha
        norm["url"] = item.get("url")
        receipts.append({"path": str(fpath.resolve()), "sha256": sha, "file": fname, "id": norm.get("id"), "advisory_id": norm.get("id"), "endpoint": norm.get("endpoint")})

        updated_dt = _parse_iso(norm.get("updated_at"))
        if cutoff_dt and updated_dt and updated_dt > cutoff_dt:
            revisions_after_cutoff[fname] = str(norm["updated_at"])

        aid = str(norm.get("id") or expected_id or "").upper()
        if aid:
            per_alias_obs.setdefault(aid, []).append(norm)

        arts = extract_advisory_artifacts(payload)
        for c in arts["commit_refs"]:
            commit_refs[(c["repo"].lower(), c["sha"])] = c
        for p in arts["pr_refs"]:
            pr_refs[(p["repo"].lower(), p["number"])] = p
        for g in arts["linked_ghsa_repos"]:
            linked_ghsa_repos[(g["repo"].lower(), g["ghsa_id"])] = g
        cwes.update(arts["cwes"])
        affected_versions.extend(arts["affected_versions"])
        fixed_versions.extend(arts["fixed_versions"])
        source_locations.extend(arts["source_code_locations"])

    # Reconcile each alias across its retained sources (priority: cve_cna > repo > global > nvd)
    endpoint_rank = {"cve_cna": 0, "repo": 1, "global": 2, "nvd": 3, "unknown": 4}
    alias_results: list[dict] = []
    withdrawal_reviews: dict[str, dict] = {}
    conflicts: list[str] = []

    for aid in assigned_upper:
        obs = sorted(per_alias_obs.get(aid) or [], key=lambda x: endpoint_rank.get(x.get("endpoint", "unknown"), 9))
        known = [o for o in obs if o.get("state") != "UNKNOWN"]
        if not known:
            alias_results.append({"id": aid, "state": "UNKNOWN", "sources": [o["file"] for o in obs]})
            continue
        distinct_states = {o["state"] for o in known}
        chosen = known[0]
        if len(distinct_states) > 1:
            conflicts.append(f"{aid}: sources disagree on state ({sorted(distinct_states)}); authoritative source {chosen['endpoint']} reports {chosen['state']}")
        alias_results.append({
            "id": aid,
            "state": chosen["state"],
            "authoritative_endpoint": chosen["endpoint"],
            "sources": [o["file"] for o in obs],
            "disputed": any(o.get("disputed") for o in obs),
        })
        if chosen["state"] in DEAD_STATES:
            reason = " ".join(chosen.get("rejected_reasons") or []) or chosen.get("reason") or f"{chosen['endpoint']} state {chosen['state']}"
            withdrawal_reviews[aid] = {
                "issuer": chosen.get("issuer") or chosen.get("endpoint"),
                "date": (chosen.get("rejected_at") or chosen.get("withdrawn_at") or "")[:10] or None,
                "reason": reason,
                "replaced_by": chosen.get("replaced_by") or [],
                "assessment": chosen.get("withdrawal_assessment") or "undetermined",
                "sources": [{"url": o["url"], "sha256": o["sha256"]} for o in known if o.get("url")],
            }

    keyed_disposition = alias_results[0]["state"] if alias_results else "UNKNOWN"
    any_active = any(a["state"] == "ACTIVE" for a in alias_results)
    any_claim_refuted = any(w["assessment"] == "claim_refuted" for w in withdrawal_reviews.values())
    all_dead = bool(alias_results) and all(a["state"] in DEAD_STATES for a in alias_results)
    shared_claim_status = (
        "CLAIM_REFUTED" if (any_claim_refuted and all_dead)
        else "ACTIVE_SHARED_CLAIM" if any_active
        else "IDENTIFIER_RETIRED_CHECK_REPLACEMENT" if all_dead
        else "UNKNOWN"
    )

    return {
        "ok": not integrity_errors,
        "integrity_errors": integrity_errors,
        "cutoff": cutoff_str,
        "advisory_disposition": keyed_disposition,
        "advisory_aliases": [{"id": a["id"], "state": a["state"]} for a in alias_results],
        "alias_details": alias_results,
        "shared_claim_status": shared_claim_status,
        "withdrawal_review_hints": withdrawal_reviews,
        "conflicts": conflicts,
        "revisions_after_cutoff": revisions_after_cutoff,
        "artifacts": {
            "commit_refs": list(commit_refs.values()),
            "pr_refs": list(pr_refs.values()),
            "linked_ghsa_repos": list(linked_ghsa_repos.values()),
            "cwes": sorted(cwes),
            "affected_versions": list(dict.fromkeys(affected_versions)),
            "fixed_versions": list(dict.fromkeys(fixed_versions)),
            "source_code_locations": list(dict.fromkeys(source_locations)),
        },
        "receipts": receipts,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Normalize GitHub, CVE CNA v5, or NVD 2.0 advisory records or reconcile an inputs directory")
    parser.add_argument("path", type=Path)
    parser.add_argument("--endpoint", choices=["auto", "global", "repo", "cve_cna", "nvd", "packet"], default="auto")
    parser.add_argument("--expected-id")
    parser.add_argument("--advisory-id", action="append", default=[], help="assigned advisory IDs when --endpoint packet")
    parser.add_argument("--cutoff", help="source coverage cutoff timestamp for --endpoint packet")
    args = parser.parse_args(argv)
    if args.endpoint == "packet" or args.path.is_dir():
        if not args.advisory_id:
            parser.error("--advisory-id is required when reconciling a packet directory")
        print(json.dumps(reconcile_advisory_packet(args.path, args.advisory_id, cutoff=args.cutoff), indent=2))
        return 0
    payload = json.loads(args.path.read_text(encoding="utf-8"))
    if args.endpoint in ("global", "repo"):
        out = normalize_github_advisory(payload, endpoint=args.endpoint, expected_id=args.expected_id)
    elif args.endpoint == "cve_cna":
        out = normalize_cve_cna(payload, expected_id=args.expected_id)
    elif args.endpoint == "nvd":
        out = normalize_nvd_cve(payload, expected_id=args.expected_id)
    else:
        out = normalize_advisory_auto(payload, filename=args.path.name, expected_id=args.expected_id)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
