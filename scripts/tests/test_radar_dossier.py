import json
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import radar_dossier as dossier


class Archive:
    def __init__(self):
        self.db = sqlite3.connect(':memory:')
        self.db.executescript("""
            CREATE TABLE ledger_source_blobs(sha256 TEXT PRIMARY KEY, body BLOB NOT NULL);
            CREATE TABLE ledger_source_manifests(class_id TEXT, revision INTEGER, record_sha256 TEXT, manifest TEXT,
                                                 PRIMARY KEY(class_id, revision));
        """)

    def execute(self, sql, params):
        if 'ANY(%s)' in sql:
            params, = params
            sql = sql.replace('ANY(%s)', '(' + ','.join('?' for _ in params) + ')').replace(' = (', ' IN (')
        return self.db.execute(sql.replace('%s', '?'), params)


def test_conclusion_keeps_the_review_summary_and_its_evidence_standard():
    record = {'verdict': 'FALSE_POSITIVE', 'case_summary': 'The issuer withdrew the identifier.'}
    assert dossier.conclusion(record) == ('An earlier review recorded FALSE_POSITIVE without a protocol version. '
                                          'The issuer withdrew the identifier.')
    assert dossier.conclusion({**record, 'protocol_version': 'current'}) == record['case_summary']
    assert dossier.conclusion({}) == 'There is no accepted attribution for this case.'


def test_dossier_follows_record_and_restores_sources_offline(tmp_path):
    archive = Archive()
    record = {'case_summary': 'The claimed defect predates the attributed change.'}
    saved = {'row': {'class_id': 'one', 'advisory_ids': ['CVE-2099-1111'], 'causal_research': record}, 'revision': 2}
    src = tmp_path / 'original'
    src.write_bytes(b'retained primary statement')
    sha = dossier.digest(src.read_bytes())
    finding = 'The parent already contains the change.'
    url = 'https://example.org/history'
    findings = [('bic', finding, 'section 1', None, src, sha),
                ('ai', 'The author confirmed their role.', 'signature', url, src, sha),
                ('bic', 'The change shipped later.', 'tag', None, src, sha),
                ('bic', finding, 'section 3', url, src, sha)]
    bundle = dossier.pack(record, findings)
    for revision in (1, 1, 2):
        dossier.store(archive, 'one', revision, record, bundle)
    assert archive.db.execute('SELECT count(*) FROM ledger_source_blobs').fetchone() == (1,)
    with pytest.raises(ValueError, match='different evidence archive'):
        dossier.store(archive, 'one', 2, record, dossier.pack(record, [
            ('bic', 'Conflicting finding.', 'section 2', None, src, sha)]))
    src.unlink()
    out = tmp_path / 'clean'
    assert dossier.restore(archive, {**saved, 'revision': 3}, out)['sources_verified'] == 1
    assert (out / 'sources' / sha).read_bytes() == b'retained primary statement'
    report = (out / 'CASE.md').read_text()
    assert report.count('## bic') == report.count(finding) == 1
    assert report.count(f'](sources/{sha})') == len(findings)
    assert (f'{finding}\n\n- [section 1](sources/{sha})\n- [section 3](sources/{sha}) · {url}'
            in report)
    assert report.index('[section 3]') < report.index('[tag]') < report.index('## ai') < report.index('[signature]')
    assert json.loads((out / 'case.json').read_text())['source_archive_revision'] == 2
    with pytest.raises(ValueError, match='new dossier directory'):
        dossier.restore(archive, saved, out)
    saved['row']['causal_research'] = {'verdict': 'NOT_AI'}
    prior = dossier.restore(archive, saved, None)
    assert prior['source_archive'] is None
    assert prior['conclusion'] == 'An earlier review recorded NOT_AI without a protocol version.'
    with pytest.raises(ValueError, match='no matching archived'):
        dossier.restore(archive, saved, tmp_path / 'missing')
    saved['row']['causal_research'] = record
    archive.db.execute("UPDATE ledger_source_blobs SET body=x'00'")
    with pytest.raises(ValueError, match='changed source'):
        dossier.restore(archive, saved, tmp_path / 'corrupt')
    assert not (tmp_path / 'corrupt').exists()


def test_dossier_rejects_unbound_primary_material(tmp_path):
    src = tmp_path / 'original'
    src.write_bytes(b'text')
    sha = dossier.digest(src.read_bytes())
    claim = ('advisory', 'Issuer statement.', 'reason', None, src, sha)
    bundle = dossier.pack({}, [claim])
    with pytest.raises(ValueError, match='exact accepted record'):
        dossier.unpack({'case_summary': 'Different decision.'}, bundle)
    with pytest.raises(ValueError, match='decisive withdrawal source'):
        dossier.pack({'withdrawal_review': {'ID': {'sources': [{'sha256': '0' * 64}]}}}, [claim])
    bundle['blobs'][sha] = 'YQ=='
    with pytest.raises(ValueError, match='checksum mismatch'):
        dossier.unpack({}, bundle)
    with pytest.raises(ValueError, match='changed primary evidence'):
        dossier.pack({}, [(*claim[:-1], '0' * 64)])
