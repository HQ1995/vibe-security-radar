import hashlib
import json

from recover_partials import recover


def test_exact_identity_and_retained_line(tmp_path):
    ledger, archive = tmp_path / "ledger", tmp_path / "old"
    base = dict(repo="org/project", advisory_ids=["CVE-2099-1234"], status="PARTIALLY_ANALYZED")
    ledger.write_text("".join(json.dumps(dict(base, class_id=k)) + "\n" for k in "abcd")
                      + json.dumps(dict(base, class_id="dup", duplicate_of_class_id="a")) + "\n")
    archived = [dict(base, class_id="a", round6_research={"remaining_gap": "Release date missing"}),
                dict(base, class_id="b", advisory_ids=["CVE-2099-5678"]),
                dict(base, class_id="c", partial_wave=[{}])]
    archive.write_text("\n" + "".join(json.dumps(r) + "\n" for r in archived))
    a, b, c, d = recover(ledger, archive)
    assert a["historical_gaps"] == {"round6_research": "Release date missing"}
    assert a["archive"]["line"] == 2
    assert a["archive"]["line_sha256"] == hashlib.sha256(archive.read_bytes().splitlines(True)[1]).hexdigest()
    assert [r["route"] for r in [a,b,c,d]] == [
        "RECHECK_RECORDED_GAP", "VERIFY_IDENTITY", "CHECK_PRIOR_WORK", "LOCATE_ARCHIVE"]
