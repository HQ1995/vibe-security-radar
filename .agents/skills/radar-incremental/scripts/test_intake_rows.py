import json
from pathlib import Path
import tempfile
import unittest

from intake_rows import admissible, admissible_high_recall, digest, select

WINDOW = {"start": "2026-10-01T00:00:00Z", "end": "2026-10-08T00:00:00Z", "inclusive": True}


def component(cid, identity="NEW_TO_UNIVERSE", repos=("https://github.com/o/p",), published="2026-10-02T00:00:00Z",
              prior=(), corroborated=None, reviewed_at=None, routing="PRODUCT_SOURCE_REVIEW", source="github"):
    record = {"source": source, "source_id": "GHSA-2345-6789-CFGH", "retired": False, "published": published,
              "github_reviewed_at": reviewed_at,
              "path": "/capture/ghsa-reviewed-0000.body", "pointer": "/0", "sha256": "0" * 64,
              "reviewed_product_repository": repos[0] if repos else None,
              "corroborated_product_repository": (corroborated[0] if corroborated else (repos[0] if repos else None)),
              "corroboration_basis": "github_reviewed_same_repo_advisory",
              "corroboration_reference": (repos[0] + "/security/advisories/GHSA-2345-6789-cfgh") if repos else None,
              "product_mapping_reference": (repos[0] + "/security/advisories/GHSA-2345-6789-cfgh") if repos else None}
    return {"class_id": cid, "identity": identity, "routing": routing, "public_ids": ["GHSA-2345-6789-CFGH"],
            "ledger_class_ids": [], "occupancy": [], "source_capture_conflicts": [], "all_sources_retired": False,
            "reviewed_product_repositories": list(repos),
            "corroborated_product_repositories": list(corroborated) if corroborated is not None else list(repos),
            "prior_universe_class_ids": list(prior),
            "source_records": [record]}


class AdmissionChecks(unittest.TestCase):
    def test_exact_publication_cutoff(self):
        window = dict(WINDOW, end="2026-10-08T00:00:00.123456Z")
        self.assertTrue(admissible(component("inside", published=window["end"]), window))
        self.assertFalse(admissible(component("outside", published="2026-10-08T00:00:00.1234561Z"), window))

    def test_policy_admits_new_and_linked_precursors_and_defers_original_universe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            capture = {"status": "COMPLETE", "window": WINDOW}
            (root / "coverage.json").write_text(json.dumps(capture))
            (root / "universe.jsonl").write_text(json.dumps({"class_id": "alias-original"}) + "\n")
            (root / "prior.jsonl").write_text(json.dumps({"class_id": "alias-other"}) + "\n"
                                              + json.dumps({"class_id": "alias-precursor"}) + "\n")
            rows = [component("alias-new"),
                    component("alias-x", "EXISTING_UNIVERSE_NOT_IN_LEDGER", prior=["alias-precursor"]),
                    component("alias-y", "EXISTING_UNIVERSE_NOT_IN_LEDGER", prior=["alias-original"]),
                    component("alias-two-repos", repos=("https://github.com/o/p", "https://github.com/o/q")),
                    component("alias-old", published="2026-09-01T00:00:00Z"),
                    {**component("alias-held"), "occupancy": [{"owner": "someone"}]}]
            (root / "delta.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
            summary = {"coverage": capture, "delta_sha256": digest(root / "delta.jsonl")}
            (root / "summary.json").write_text(json.dumps(summary))
            admitted, deferred = select(root / "delta.jsonl", root / "coverage.json", root / "universe.jsonl",
                                        [root / "prior.jsonl"])
            (root / "delta.jsonl").write_text("")
            with self.assertRaisesRegex(ValueError, "classified delta"):
                select(root / "delta.jsonl", root / "coverage.json", root / "universe.jsonl", [root / "prior.jsonl"])
        self.assertEqual([r["class_id"] for r in admitted], ["alias-new", "alias-precursor"])
        self.assertEqual([d["class_id"] for d in deferred], ["alias-original"])
        new, precursor = admitted
        self.assertEqual(new["status"], "UNANALYZED")
        self.assertEqual(new["repo"], "o/p")
        self.assertEqual(new["source_intake"]["repository_mapping"]["repository"], "o/p")
        self.assertNotIn("prior_identity", new["source_intake"])
        self.assertEqual(precursor["source_intake"]["prior_identity"]["line"], 2)

    def test_high_recall_recovers_cross_window_promotion_and_rejects_pre_floor(self):
        # Advisory published in prior window, promoted to reviewed in current window
        promoted = component(
            "alias-promoted",
            identity="EXISTING_UNIVERSE_NOT_IN_LEDGER",
            published="2026-09-20T00:00:00Z",
            reviewed_at="2026-10-03T00:00:00Z",
            prior=["alias-promoted"],
        )
        self.assertFalse(admissible(promoted, WINDOW))
        self.assertTrue(admissible_high_recall(promoted, WINDOW))

        # Advisory published before 2025-05-01 floor must always be rejected
        too_old = component(
            "alias-too-old",
            published="2025-04-30T23:59:59Z",
            reviewed_at="2026-10-03T00:00:00Z",
        )
        self.assertFalse(admissible_high_recall(too_old, WINDOW))

        # Corroborated unreviewed GHSA / NVD with commit proof is admissible in high-recall mode
        unreviewed = component(
            "alias-unrev",
            repos=(),
            corroborated=("https://github.com/o/p",),
            routing="REPOSITORY_DISCOVERY",
            source="nvd",
        )
        unreviewed["source_records"][0]["corroboration_basis"] = "nvd_commit_or_pr_reference"
        self.assertFalse(admissible(unreviewed, WINDOW))
        self.assertTrue(admissible_high_recall(unreviewed, WINDOW))

        # Off-ledger precursor join (NVD + GHSA precursors) resolved cleanly in high-recall mode
        joined = component(
            "alias-joined",
            identity="EXISTING_UNIVERSE_NOT_IN_LEDGER",
            routing="IDENTITY_CONFLICT",
            prior=["alias-p1", "alias-p2"],
        )
        self.assertFalse(admissible(joined, WINDOW))
        self.assertTrue(admissible_high_recall(joined, WINDOW))

        # Retired advisory must always be rejected even in high-recall mode
        retired = {**component("alias-retired"), "all_sources_retired": True}
        self.assertFalse(admissible_high_recall(retired, WINDOW))


if __name__ == "__main__":
    unittest.main()
