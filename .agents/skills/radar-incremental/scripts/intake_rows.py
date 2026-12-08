#!/usr/bin/env python3
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

from build_delta import class_id as canonical_class_id, timestamp
from repository_policy import is_product_repository

POLICY = ("New since the original universe, active reviewed advisory published in the frozen incremental "
          "window, one corroborated product repository, no identity/source conflict or foreign occupancy. "
          "Includes explicitly linked earlier off-ledger precursor identities; preserve their existing class_id.")
HIGH_RECALL_POLICY = (
    "In-window (>=2025-05-01 UTC) active advisory (reviewed GHSA with corroborated product repository, "
    "or commit/PR-corroborated unreviewed GHSA / NVD CVE), non-product/PoC/metadata repositories excluded, "
    "no retired sources, no ledger conflict or foreign occupancy; includes advisories promoted to reviewed "
    "across window boundaries and resolves off-ledger-only precursor joins cleanly."
)
MAPPING_BASIS = ("GitHub reviewed source_code_location corroborated by a same-repository security advisory; "
                 "intake mapping only.")
LEDGER_WINDOW_FLOOR = "2025-05-01T00:00:00Z"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def instant(value: str) -> datetime:
    text = value.strip().upper().replace("Z", "+00:00")
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def owner(component: dict) -> str:
    if component["identity"] == "EXISTING_UNIVERSE_NOT_IN_LEDGER":
        return component["prior_universe_class_ids"][0]
    return component["class_id"]


def reviewed_records(component: dict) -> list[dict]:
    return [r for r in component["source_records"] if r["source"] == "github" and not r["retired"]
            and "/ghsa-reviewed-" in r["path"] and r.get("reviewed_product_repository")]


def admissible(component: dict, window: dict) -> bool:
    start, end = timestamp(window["start"]), timestamp(window["end"])
    return (component["routing"] == "PRODUCT_SOURCE_REVIEW"
            and component["identity"] in {"NEW_TO_UNIVERSE", "EXISTING_UNIVERSE_NOT_IN_LEDGER"}
            and not component["ledger_class_ids"] and not component["occupancy"]
            and not component["source_capture_conflicts"] and not component["all_sources_retired"]
            and len(component["reviewed_product_repositories"]) == 1
            and (component["identity"] != "EXISTING_UNIVERSE_NOT_IN_LEDGER"
                 or len(component["prior_universe_class_ids"]) == 1)
            and any(start <= timestamp(r["published"]) <= end for r in reviewed_records(component)))


def _corroborated_records(component: dict) -> list[dict]:
    return [
        r for r in component["source_records"]
        if not r["retired"] and (r.get("corroborated_product_repository") or r.get("reviewed_product_repository"))
    ]


def _unique_product_repositories(component: dict) -> list[str]:
    by_lower: dict[str, str] = {}
    for repo in (component.get("corroborated_product_repositories") or component.get("reviewed_product_repositories") or []):
        if is_product_repository(repo):
            by_lower.setdefault(repo.lower(), repo)
    return [by_lower[k] for k in sorted(by_lower)]


def admissible_high_recall(component: dict, window: dict, *, floor: str = LEDGER_WINDOW_FLOOR) -> bool:
    """High-recall, low-FPR admission gate closing all four post-Aug-26 recall gaps.

    - Enforces ``earliest_published >= floor`` (blocks all pre-2025-05-01 out-of-window leaks).
    - Blocks all retired/rejected/withdrawn advisories, source conflicts, ledger conflicts, and foreign claims.
    - Resolves off-ledger-only precursor joins when zero ledger rows own the component.
    - Accepts reviewed GHSAs promoted across window boundaries (via ``github_reviewed_at`` or ``modified``)
      as well as commit/PR-corroborated unreviewed GHSAs and NVD CVEs on verified product repositories.
    """
    if component["ledger_class_ids"] or component["occupancy"] or component["source_capture_conflicts"]:
        return False
    if component.get("all_sources_retired") or component.get("retired_source_records"):
        return False
    repos = _unique_product_repositories(component)
    if len(repos) != 1:
        return False
    pubs = [timestamp(r["published"]) for r in component["source_records"] if r.get("published")]
    if not pubs or min(pubs) < timestamp(floor):
        return False
    start, end = timestamp(window["start"]), timestamp(window["end"])
    recs = _corroborated_records(component)
    if not recs:
        return False
    for r in recs:
        if r.get("published") and start <= timestamp(r["published"]) <= end:
            return True
        if r.get("github_reviewed_at") and start <= timestamp(r["github_reviewed_at"]) <= end:
            return True
        if r.get("source") == "github" and "/ghsa-reviewed-" in str(r.get("path") or "") and r.get("modified"):
            if start <= timestamp(r["modified"]) <= end:
                return True
    return False


def _repo_slug(repo_url: str) -> str:
    if repo_url.startswith("https://github.com/"):
        return repo_url.removeprefix("https://github.com/")
    return repo_url.removeprefix("https://").removeprefix("http://")


def row(component: dict, window: dict, delta: Path, delta_sha: str, coverage_sha: str, *, high_recall: bool = False) -> dict:
    if high_recall:
        repos = _unique_product_repositories(component)
        repository = repos[0]
        label = "incremental-high-recall-intake-" + instant(window["end"]).strftime("%Y%m%d")
        cid = (
            owner(component)
            if component["identity"] == "EXISTING_UNIVERSE_NOT_IN_LEDGER" and len(component["prior_universe_class_ids"]) == 1
            else canonical_class_id(component["public_ids"])
        )
        recs = _corroborated_records(component)
        basis = recs[0].get("corroboration_basis") or MAPPING_BASIS
        evidence = [
            {
                "reference": r.get("corroboration_reference") or r.get("product_mapping_reference"),
                "repository": r.get("corroborated_product_repository") or r.get("reviewed_product_repository"),
                "source_id": r["source_id"],
            }
            for r in recs
        ]
        slug = _repo_slug(repository)
        return {"advisories": len(component["public_ids"]), "advisory_ids": component["public_ids"],
                "advisory_ids_source": label, "class_id": cid,
                "repo": slug, "status": "UNANALYZED",
                "source_intake": {
                    "admission_policy": HIGH_RECALL_POLICY, "delta_path": str(delta.resolve()), "delta_sha256": delta_sha,
                    "records": component["source_records"],
                    "repository_mapping": {"basis": basis, "repository": slug, "evidence": evidence},
                    "research_acceptance": "NOT_ASSESSED_BY_INTAKE",
                    "source_coverage_sha256": coverage_sha,
                    "window": {key: window[key] for key in ("end", "inclusive", "start")}}}
    repository = component["reviewed_product_repositories"][0]
    label = "incremental-reviewed-intake-" + instant(window["end"]).strftime("%Y%m%d")
    return {"advisories": len(component["public_ids"]), "advisory_ids": component["public_ids"],
            "advisory_ids_source": label, "class_id": owner(component),
            "repo": repository.removeprefix("https://github.com/"), "status": "UNANALYZED",
            "source_intake": {
                "admission_policy": POLICY, "delta_path": str(delta.resolve()), "delta_sha256": delta_sha,
                "records": component["source_records"],
                "repository_mapping": {
                    "basis": MAPPING_BASIS, "repository": repository.removeprefix("https://github.com/"),
                    "evidence": [{"reference": r["product_mapping_reference"],
                                  "repository": r["reviewed_product_repository"], "source_id": r["source_id"]}
                                 for r in reviewed_records(component)]},
                "research_acceptance": "NOT_ASSESSED_BY_INTAKE",
                "source_coverage_sha256": coverage_sha,
                "window": {key: window[key] for key in ("end", "inclusive", "start")}}}


def prior_identities(prior: list[Path]) -> dict[str, dict]:
    found = {}
    for path in prior:
        sha = digest(path)
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if line.strip():
                found[json.loads(line)["class_id"]] = {
                    "line": number, "path": str(path.resolve()), "sha256": sha
                }
    return found


def select(delta: Path, coverage: Path, universe: Path, prior: list[Path], *, mode: str = "strict") -> tuple[list[dict], list[dict]]:
    if mode not in ("strict", "high-recall"):
        raise ValueError(f"unsupported intake mode: {mode}")
    high_recall = mode == "high-recall"
    capture_bytes, delta_bytes = coverage.read_bytes(), delta.read_bytes()
    capture = json.loads(capture_bytes)
    summary = json.loads(delta.with_name("summary.json").read_text())
    delta_sha, coverage_sha = hashlib.sha256(delta_bytes).hexdigest(), hashlib.sha256(capture_bytes).hexdigest()
    if (capture.get("status") != "COMPLETE" or summary.get("coverage") != capture
            or summary.get("delta_sha256") != delta_sha):
        raise ValueError("intake requires the classified delta and its completed capture")
    window = capture["window"]
    original = {json.loads(line)["class_id"] for line in universe.read_text().splitlines() if line.strip()}
    earlier = prior_identities(prior)
    admitted, deferred = {}, []
    for line in delta_bytes.splitlines():
        component = json.loads(line)
        if high_recall:
            if not admissible_high_recall(component, window):
                continue
        else:
            if not admissible(component, window):
                continue
        if not high_recall and component["identity"] == "EXISTING_UNIVERSE_NOT_IN_LEDGER" and owner(component) in original:
            deferred.append({"class_id": owner(component), "public_ids": component["public_ids"],
                             "routing": "PRODUCT_SOURCE_REVIEW",
                             "reason": "original-universe identity; admitting it would widen the funnel policy"})
            continue
        candidate_row = row(component, window, delta, delta_sha, coverage_sha, high_recall=high_recall)
        cid = candidate_row["class_id"]
        if cid in admitted:
            raise ValueError(f"{cid}: two components claim one class ID; resolve the identity conflict")
        admitted[cid] = candidate_row
        if component["identity"] == "EXISTING_UNIVERSE_NOT_IN_LEDGER" and len(component["prior_universe_class_ids"]) == 1:
            if cid in earlier:
                admitted[cid]["source_intake"]["prior_identity"] = earlier[cid]
            elif not high_recall:
                raise ValueError(f"{cid}: off-ledger precursor missing from the prior delta chain")
    return [admitted[key] for key in sorted(admitted)], deferred


def main() -> int:
    parser = argparse.ArgumentParser(description='Select admissible new ledger rows from a verified delta; never writes Neon')
    parser.add_argument("--delta", type=Path, required=True, help="classification/delta.jsonl from build_delta.py")
    parser.add_argument("--capture", type=Path, required=True, help="the capture directory the delta classified")
    parser.add_argument("--universe", type=Path, required=True, help="the original universe rows")
    parser.add_argument("--prior-delta", type=Path, action="append", default=[],
                        help="earlier delta.jsonl files, oldest first (the same chain build_delta used)")
    parser.add_argument("--mode", choices=("strict", "high-recall"), default="strict",
                        help="admission policy mode (strict preserves legacy reviewed-only rule; high-recall closes post-Aug-26 recall gaps)")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    rows, deferred = select(args.delta, args.capture / "coverage.json", args.universe, args.prior_delta, mode=args.mode)
    args.out.mkdir(parents=True, exist_ok=False)
    (args.out / "new-ledger-rows.jsonl").write_text(
        "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows))
    (args.out / "deferred.jsonl").write_text("".join(json.dumps(d, sort_keys=True) + "\n" for d in deferred))
    (args.out / "manifest.txt").write_text("".join(r["class_id"] + "\n" for r in rows))
    summary = {"admitted": len(rows), "deferred": len(deferred), "delta_sha256": digest(args.delta),
               "rows_sha256": digest(args.out / "new-ledger-rows.jsonl"),
               "policy": HIGH_RECALL_POLICY if args.mode == "high-recall" else POLICY,
               "mode": args.mode}
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
