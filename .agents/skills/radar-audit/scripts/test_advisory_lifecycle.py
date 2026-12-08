#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import advisory_lifecycle as al


def test_global_rest_lifecycle_rules():
    active = {
        "ghsa_id": "GHSA-1234-5678-90ab",
        "published_at": "2026-01-10T00:00:00Z",
        "withdrawn_at": None,
        "identifiers": None,
        "references": None,
    }
    assert al.normalize_github_advisory(active, endpoint="global", expected_id="GHSA-1234-5678-90AB")["state"] == "ACTIVE"

    withdrawn = {**active, "withdrawn_at": "2026-02-01T12:00:00Z"}
    assert al.normalize_github_advisory(withdrawn, endpoint="global")["state"] == "WITHDRAWN"

    # Null published_at or omitted/malformed withdrawn_at stays UNKNOWN
    assert al.normalize_github_advisory({**active, "published_at": None}, endpoint="global")["state"] == "UNKNOWN"
    assert al.normalize_github_advisory({"ghsa_id": "GHSA-1234-5678-90ab", "published_at": "2026-01-10T00:00:00Z"}, endpoint="global")["state"] == "UNKNOWN"
    assert al.normalize_github_advisory({**active, "withdrawn_at": False}, endpoint="global")["state"] == "UNKNOWN"
    assert al.normalize_github_advisory(active, endpoint="global", expected_id="GHSA-aaaa-bbbb-cccc")["state"] == "UNKNOWN"


def test_repo_rest_lifecycle_rules():
    base = {"ghsa_id": "GHSA-1234-5678-90ab", "published_at": None, "withdrawn_at": None}
    assert al.normalize_github_advisory({**base, "state": "published"}, endpoint="repo")["state"] == "ACTIVE"
    assert al.normalize_github_advisory({**base, "state": "withdrawn"}, endpoint="repo")["state"] == "WITHDRAWN"
    for non_terminal in ("draft", "triage", "closed"):
        res = al.normalize_github_advisory({**base, "state": non_terminal}, endpoint="repo")
        assert res["state"] == "UNKNOWN" and res["raw_state"] == non_terminal


def test_cve_cna_v5_lifecycle_and_withdrawal_classification():
    pub = {
        "cveMetadata": {
            "cveId": "CVE-2026-11111",
            "state": "PUBLISHED",
            "datePublished": "2026-03-01T00:00:00Z",
            "dateUpdated": "2026-03-05T00:00:00Z",
        },
        "containers": {"cna": {"providerMetadata": {"shortName": "GitHub_M"}, "tags": ["disputed"]}},
    }
    res_pub = al.normalize_cve_cna(pub, expected_id="CVE-2026-11111")
    assert res_pub["state"] == "ACTIVE" and res_pub["disputed"] is True and res_pub["issuer"] == "GitHub_M"
    assert al.normalize_cve_cna(pub, expected_id="CVE-2026-99999")["state"] == "UNKNOWN"

    dup = {
        "cveMetadata": {"cveId": "CVE-2026-22222", "state": "REJECTED", "dateRejected": "2026-04-01T00:00:00Z"},
        "containers": {
            "cna": {
                "providerMetadata": {"shortName": "MITRE"},
                "rejectedReasons": [{"lang": "en", "value": "Duplicate of CVE-2026-33333."}],
                "replacedBy": ["CVE-2026-33333"],
            }
        },
    }
    res_dup = al.normalize_cve_cna(dup)
    assert res_dup["state"] == "DUPLICATE"
    assert res_dup["withdrawal_assessment"] == "identifier_only"
    assert res_dup["replaced_by"] == ["CVE-2026-33333"]

    refuted = {
        "cveMetadata": {"cveId": "CVE-2026-44444", "state": "REJECTED", "dateRejected": "2026-04-02T00:00:00Z"},
        "containers": {
            "cna": {
                "providerMetadata": {"shortName": "VendorCNA"},
                "rejectedReasons": [{"lang": "en", "value": "Not a security vulnerability; intended behavior by design."}],
            }
        },
    }
    res_ref = al.normalize_cve_cna(refuted)
    assert res_ref["state"] == "REJECTED"
    assert res_ref["withdrawal_assessment"] == "claim_refuted"


def test_nvd_lifecycle_and_artifact_extraction():
    nvd_active = {
        "resultsPerPage": 1,
        "vulnerabilities": [{
            "cve": {
                "id": "CVE-2026-55555",
                "vulnStatus": "Analyzed",
                "published": "2026-05-01T00:00:00.000",
                "lastModified": "2026-05-02T00:00:00.000",
                "references": [
                    {"url": "https://github.com/acme/widget/commit/" + "a" * 40},
                    {"url": "https://github.com/acme/widget/pull/42"},
                    {"url": "https://github.com/acme/widget/security/advisories/GHSA-1111-2222-3333"},
                ],
                "weaknesses": [{"description": [{"value": "CWE-79"}]}],
            }
        }],
    }
    res = al.normalize_nvd_cve(nvd_active, expected_id="CVE-2026-55555")
    assert res["state"] == "ACTIVE"
    arts = al.extract_advisory_artifacts(nvd_active)
    assert arts["commit_refs"] == [{"repo": "acme/widget", "sha": "a" * 40}]
    assert arts["pr_refs"] == [{"repo": "acme/widget", "number": 42}]
    assert arts["linked_ghsa_repos"] == [{"repo": "acme/widget", "ghsa_id": "GHSA-1111-2222-3333"}]
    assert "CWE-79" in arts["cwes"]

    nvd_rej = {"id": "CVE-2026-66666", "vulnStatus": "Rejected", "descriptions": [{"lang": "en", "value": "Rejected reason: duplicate of CVE-2026-77777."}]}
    res_rej = al.normalize_nvd_cve(nvd_rej)
    assert res_rej["state"] == "DUPLICATE" and res_rej["replaced_by"] == ["CVE-2026-77777"]


def test_reconcile_advisory_packet_distinguishes_identifier_retirement_from_refutation(tmp_path):
    inputs = tmp_path / "inputs"
    inputs.mkdir()

    def write_src(name, obj):
        raw = json.dumps(obj, indent=2).encode("utf-8")
        (inputs / name).write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    cna_sha = write_src("00-CVE-2026-10001-CNA.json", {
        "cveMetadata": {"cveId": "CVE-2026-10001", "state": "REJECTED", "dateUpdated": "2026-12-01T00:00:00Z"},
        "containers": {
            "cna": {
                "providerMetadata": {"shortName": "MITRE"},
                "rejectedReasons": [{"lang": "en", "value": "Duplicate of CVE-2026-10002."}],
                "replacedBy": ["CVE-2026-10002"],
            }
        },
    })
    ghsa_sha = write_src("01-GHSA-aaaa-bbbb-cccc.json", {
        "ghsa_id": "GHSA-aaaa-bbbb-cccc",
        "published_at": "2026-06-01T00:00:00Z",
        "updated_at": "2026-06-02T00:00:00Z",
        "withdrawn_at": None,
        "vulnerabilities": [{"vulnerable_version_range": "< 1.2.3", "first_patched_version": "1.2.3"}],
        "references": ["https://github.com/acme/app/commit/" + "b" * 40],
    })
    (inputs / "SOURCES.json").write_text(json.dumps({
        "cutoff": "2026-11-28T23:59:59Z",
        "sources": [
            {"id": "CVE-2026-10001", "retained": True, "file": "00-CVE-2026-10001-CNA.json", "sha256": cna_sha, "url": "https://cveawg.mitre.org/api/cve/CVE-2026-10001"},
            {"id": "GHSA-aaaa-bbbb-cccc", "retained": True, "file": "01-GHSA-aaaa-bbbb-cccc.json", "sha256": ghsa_sha, "url": "https://api.github.com/advisories/GHSA-aaaa-bbbb-cccc"},
        ],
    }), encoding="utf-8")

    rec = al.reconcile_advisory_packet(inputs, ["CVE-2026-10001", "GHSA-aaaa-bbbb-cccc"])
    assert rec["ok"] is True
    assert rec["advisory_disposition"] == "DUPLICATE"
    assert rec["shared_claim_status"] == "ACTIVE_SHARED_CLAIM"
    assert rec["withdrawal_review_hints"]["CVE-2026-10001"]["assessment"] == "identifier_only"
    assert "00-CVE-2026-10001-CNA.json" in rec["revisions_after_cutoff"]
    assert rec["artifacts"]["commit_refs"] == [{"repo": "acme/app", "sha": "b" * 40}]
    assert rec["artifacts"]["affected_versions"] == ["< 1.2.3"]
    assert rec["artifacts"]["fixed_versions"] == ["1.2.3"]
