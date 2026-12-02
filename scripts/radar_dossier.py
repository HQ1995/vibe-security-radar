"""Archive the primary sources supporting a case revision, indexed by content hash."""
import base64
import hashlib
import json
import re
from pathlib import Path
from tempfile import TemporaryDirectory


def digest(data):
    return hashlib.sha256(data).hexdigest()


def conclusion(record):
    verdict = record.get('verdict')
    summary = record.get('case_summary')
    legacy = f'An earlier review recorded {verdict} without a protocol version.' if verdict and not record.get('protocol_version') else ''
    if isinstance(summary, str) and summary.strip():
        return ' '.join(filter(None, (legacy, summary.strip())))
    causal = {
        'AI_ROOT_CAUSE': 'The accepted evidence attributes the introduction of the defect to an AI-assisted change.',
        'AI_CODE_FLAWED': 'The accepted evidence ties an AI-assisted change to flawed code, exposure or incomplete repair.',
        'NOT_AI': 'The review identifies the vulnerability and did not establish causal AI involvement.',
        'FALSE_POSITIVE': 'The reviewed evidence refutes the scoped vulnerability claim.',
        'EVIDENCE_GAP': 'A decisive fact for this case remains unknown.',
    }.get(verdict, 'There is no accepted attribution for this case.')
    marker = record.get('fix_ai_marker')
    state = marker.get('state') if isinstance(marker, dict) else None
    repair = {'PRESENT': 'The repair carries an AI attribution marker.',
              'ABSENT': 'No AI marker was found on the examined repair.',
              'ANNOTATION_ONLY': 'The repair has an annotation of limited attribution scope.'}.get(state)
    return ' '.join(filter(None, (legacy or causal, repair)))


def fingerprint(record):
    return digest(json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode())


def manifest_of(bundle):
    return {k: bundle[k] for k in ('record_sha256', 'claims')}


def pack(record, findings):
    blobs, claims = {}, []
    for dimension, finding, locator, url, path, sha in findings:
        data = Path(path).read_bytes()
        if not data or digest(data) != sha:
            raise ValueError(f'missing or changed primary evidence: {path}')
        blobs[sha] = base64.b64encode(data).decode('ascii')
        item = dict(dimension=dimension, finding=finding, locator=locator, sha256=sha)
        if url:
            item['url'] = url
        if item not in claims:
            claims.append(item)
    bundle = dict(record_sha256=fingerprint(record), claims=claims, blobs=blobs)
    unpack(record, bundle)
    return bundle


def unpack(record, bundle):
    if not isinstance(bundle, dict) or bundle.get('record_sha256') != fingerprint(record):
        raise ValueError('source bundle must identify this exact accepted record')
    claims, blobs = bundle.get('claims'), bundle.get('blobs')
    if not isinstance(claims, list) or not claims or not isinstance(blobs, dict):
        raise ValueError('source bundle needs claims and primary-source bytes')
    for claim in claims:
        if not isinstance(claim, dict) or any(not isinstance(claim.get(k), str) or not claim[k].strip()
                for k in ('dimension', 'finding', 'locator', 'sha256')):
            raise ValueError('each evidence claim needs a finding, dimension, locator and digest')
    if set(blobs) != {item['sha256'] for item in claims}:
        raise ValueError('evidence claims and source digests differ')
    for review in (record.get('withdrawal_review') or {}).values():
        if any(pin['sha256'] not in blobs for pin in review['sources']):
            raise ValueError('a decisive withdrawal source was omitted from the archived findings')
    data = {}
    for sha, encoded in blobs.items():
        if not re.fullmatch('[0-9a-f]{64}', sha) or not isinstance(encoded, str):
            raise ValueError('invalid evidence digest or encoding')
        body = base64.b64decode(encoded, validate=True)
        if not body or digest(body) != sha:
            raise ValueError(f'evidence checksum mismatch: {sha}')
        data[sha] = body
    return data


def store(conn, class_id, revision, record, bundle):
    blobs = unpack(record, bundle)
    for sha, body in sorted(blobs.items()):
        conn.execute('INSERT INTO ledger_source_blobs (sha256, body) VALUES (%s,%s) ON CONFLICT DO NOTHING',
                     (sha, body))
    manifest = manifest_of(bundle)
    result = conn.execute('INSERT INTO ledger_source_manifests (class_id, revision, record_sha256, manifest) VALUES (%s,%s,%s,%s) '
                          'ON CONFLICT DO NOTHING RETURNING revision',
                          (class_id, revision, manifest['record_sha256'], json.dumps(manifest, ensure_ascii=False))).fetchone()
    if not result:
        saved = load_manifest(conn, class_id, revision)
        if saved != manifest:
            raise ValueError(f'a different evidence archive already exists for {class_id} revision {revision}')


def load_manifest(conn, class_id, revision):
    result = conn.execute('SELECT manifest FROM ledger_source_manifests WHERE class_id=%s AND revision=%s',
                          (class_id, revision)).fetchone()
    return json.loads(result[0]) if result else None


def restore(conn, saved, out):
    row, revision = saved['row'], saved['revision']
    record = row.get('causal_research') or {}
    found = conn.execute('SELECT revision, manifest FROM ledger_source_manifests WHERE class_id=%s '
                         'AND revision <= %s AND record_sha256=%s ORDER BY revision DESC LIMIT 1',
                         (row['class_id'], revision, fingerprint(record))).fetchone()
    manifest = json.loads(found[1]) if found else None
    summary = {**saved, 'conclusion': conclusion(record), 'source_archive': manifest,
               'source_archive_revision': found[0] if found else None}
    if not out:
        return summary
    if not manifest or manifest['record_sha256'] != fingerprint(record):
        raise ValueError('this accepted revision has no matching archived sources')
    if out.exists():
        raise ValueError('choose a new dossier directory')
    hashes = sorted({x['sha256'] for x in manifest['claims']})
    rows = conn.execute('SELECT sha256, body FROM ledger_source_blobs WHERE sha256 = ANY(%s)', (hashes,)).fetchall()
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out.parent) as tmp:
        dest = Path(tmp) / 'dossier'
        sources = dest / 'sources'
        sources.mkdir(parents=True)
        if {sha for sha, _ in rows} != set(hashes):
            raise ValueError('archive is missing source bytes')
        for sha, body in rows:
            if not re.fullmatch('[0-9a-f]{64}', sha) or not body or digest(body) != sha:
                raise ValueError('archive contains changed source bytes')
            (sources / sha).write_bytes(body)
        (dest / 'case.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n')
        (dest / 'SHA256SUMS').write_text(''.join(f'{sha}  sources/{sha}\n' for sha in hashes))
        report = ['# ' + ', '.join(row['advisory_ids']), summary['conclusion']]
        sections = {}
        for claim in manifest['claims']:
            findings = sections.setdefault(claim['dimension'], {})
            citation = f"- [{claim['locator']}](sources/{claim['sha256']})"
            if claim.get('url'):
                citation += f" · {claim['url']}"
            findings.setdefault(claim['finding'], []).append(citation)
        for dimension, findings in sections.items():
            report.append(f'## {dimension}')
            for finding, citations in findings.items():
                report.extend([finding, '\n'.join(citations)])
        if record.get('remaining_gap'):
            report.extend(['## Open question', str(record['remaining_gap'])])
        (dest / 'CASE.md').write_text('\n\n'.join(report) + '\n')
        dest.rename(out)
    return {'class_id': row['class_id'], 'revision': revision, 'sources_verified': len(hashes), 'directory': str(out)}
