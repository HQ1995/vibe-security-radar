#!/usr/bin/env python3
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
from tempfile import TemporaryDirectory
from contextlib import nullcontext
import urllib.error
import urllib.request
import uuid

import claims
import radar_dossier
import radar_focus
import ledger_store
import radar_submission
from audit_envelope import status_of_verdict
from audit_record_gates import CURRENT_PROTOCOL as CONTRACT_VERSION, VERDICT_RULES_TEXT, check_record, check_record_strict, check_withdrawal_review, claimed_disclosure, load_record
from audit_reduction_gate import CAUSAL_DIMENSIONS, RESEARCH_CONTRACT, WORK_DIMENSIONS, check_delivery, check_research_work, digest
from compare_slots import RESEARCH_FIELDS, research_differences_many

REPO = Path(__file__).resolve().parents[1]
RESEARCH = REPO / 'research'
SKILLS = REPO / '.agents' / 'skills'
ASSIGNMENTS = SKILLS / 'radar-lead' / 'assignments'
MODELS = SKILLS / 'radar-lead' / 'models.json'
CLONES = REPO / '.ai-slop' / 'state' / 'repos'
LANE_FILES = ('REPORT.md', 'record.json', 'research.json', 'SUMMARY.md')
MINUTES = {'auditor': 25, 'adjudicator': 25, 'reviewer': 15}
AI_STATUSES = ledger_store.AI_STATUSES
CLOSED = {'LANDED', 'FOREIGN_HOLD', 'STOPPED', 'RETURNED'}
GITHUB_API_VERSION = '2026-03-10'


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def read(path: Path) -> dict:
    return load_record(Path(path).read_text())


def write(path: Path, value: dict) -> None:
    path = Path(path)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + '\n')
    temporary.replace(path)


def run_dir(run: str) -> Path:
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]*', run or ''):
        raise ValueError('run must be a plain identifier')
    return RESEARCH / run


def case_dir(run: str, key: str) -> Path:
    case = run_dir(run) / key
    if not (case / 'case.json').is_file():
        raise ValueError(f'no prepared case {run}/{key}')
    return case


def cases(run: str) -> list[Path]:
    return sorted(p for p in run_dir(run).glob('[0-9][0-9][0-9]') if (p / 'case.json').is_file())


def roster() -> dict[str, list[str]]:
    return read(MODELS)


def auditor_model(name: str) -> str:
    return {'group/auto-deepseek-v4-1-flash': 'auto/deepseek-v4.1-flash',
            'group/auto-claude-haiku-5-5': 'auto/claude-haiku-5-5'}.get(name, name)


def lanes_of(info: dict) -> list[str]:
    return info.get('lanes') or ['auditor1', 'auditor2']


def roles_of(info: dict) -> list[str]:
    return [*lanes_of(info), *(['factcheck'] if info.get('focused') else []), 'adjudicator', 'reviewer']


def state_of(case: Path) -> dict:
    path = case / 'state.json'
    return read(path) if path.exists() else {'phase': 'PREPARING'}


def set_state(case: Path, phase: str, **detail) -> dict:
    state = {'phase': phase, 'at': now(), **detail}
    write(case / 'state.json', state)
    return {'case': case.name, **state}


def ledger(case: Path, *args: str, structured: bool = True):
    receipts = case / 'land' / 'receipts'
    receipts.mkdir(parents=True, exist_ok=True)
    stem = receipts / f'{len(list(receipts.glob("*.json"))):03d}-{args[0]}'
    argv = [sys.executable, '-B', str(REPO / 'scripts' / 'ledger_store.py'), *args]
    result = subprocess.run(argv, cwd=REPO, capture_output=True, text=True, check=False)
    Path(f'{stem}.stdout').write_text(result.stdout)
    Path(f'{stem}.stderr').write_text(result.stderr)
    write(Path(f'{stem}.json'), {'argv': argv, 'exit_code': result.returncode, 'at': now()})
    if result.returncode:
        raise ValueError(f'ledger {args[0]} failed; see {stem}.json')
    return load_record(result.stdout) if structured else result.stdout


def contract() -> dict:
    def git(*args):
        return subprocess.run(['git', '-C', str(REPO), *args], capture_output=True, text=True).stdout.strip()
    return {'version': CONTRACT_VERSION, 'withdrawal_review': True, 'case_dossier': True, 'attribution_first': True, 'commit': git('rev-parse', 'HEAD') or None,
            'uncommitted_changes': bool(git('status', '--porcelain', '--', '.agents/skills', 'scripts'))}


_HOST_RATE_LOCK = threading.Lock()
_HOST_NEXT_ALLOWED: dict[str, float] = {}


def _wait_host_rate_limit(host: str, pause: float) -> None:
    """Enforce per-host spacing without blocking independent hosts or sleeping before the first request."""
    while True:
        with _HOST_RATE_LOCK:
            now_m = time.monotonic()
            allowed_at = _HOST_NEXT_ALLOWED.get(host, 0.0)
            if now_m >= allowed_at:
                _HOST_NEXT_ALLOWED[host] = now_m + pause
                return
            wait = allowed_at - now_m
        time.sleep(min(wait, 0.5))


def fetch_advisory(advisory_id: str, path: Path, *, issuer=False, repo=None) -> dict:
    upper = advisory_id.upper()
    if upper.startswith('GHSA-'):
        url = (f'https://api.github.com/repos/{repo}/security-advisories/{advisory_id}' if repo
               else 'https://api.github.com/advisories/' + advisory_id)
        headers = {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': GITHUB_API_VERSION}
        if not repo and os.environ.get('GITHUB_TOKEN'):
            headers['Authorization'] = 'Bearer ' + os.environ['GITHUB_TOKEN']
        host, pause = 'api.github.com', 0.3
    elif upper.startswith('CVE-') and issuer:
        url = 'https://cveawg.mitre.org/api/cve/' + upper
        headers = {'Accept': 'application/json'}
        host, pause = 'cveawg.mitre.org', 0.3
    elif upper.startswith('CVE-'):
        url = 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + upper
        headers = {'Accept': 'application/json'}
        if os.environ.get('NVD_API_KEY'):
            headers['apiKey'] = os.environ['NVD_API_KEY']
        host, pause = 'services.nvd.nist.gov', (0.7 if 'apiKey' in headers else 6.1)
    else:
        return {'retained': False, 'note': 'unrecognized identifier; retrieve the official record yourself'}
    _wait_host_rate_limit(host, pause)

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    started = now()
    try:
        response = urllib.request.build_opener(NoRedirect).open(urllib.request.Request(url, headers=headers), timeout=45)
        status, body = response.status, response.read()
    except urllib.error.HTTPError as exc:
        status, body = exc.code, exc.read()
    except (urllib.error.URLError, OSError) as exc:
        return {'retained': False, 'url': url, 'started_at': started, 'error': str(exc)}
    path.write_bytes(body)
    result = {'retained': status == 200, 'url': url, 'status': status, 'file': path.name,
              'sha256': digest(path), 'started_at': started, 'captured_at': now()}
    if repo and result['retained']:
        try:
            advisory = read(path)
            if (str(advisory.get('ghsa_id')).upper() != upper or advisory.get('state') != 'published'):
                raise ValueError('response does not identify the requested published advisory')
        except ValueError as exc:
            result.update(retained=False, error=str(exc))
    return result


def cna_repository_advisories(path: Path, advisory: str):
    try:
        cve = read(path)
    except (UnicodeError, ValueError):
        return
    metadata = cve.get('cveMetadata') if isinstance(cve, dict) else None
    if not isinstance(metadata, dict) or metadata.get('cveId') != advisory.upper():
        return
    containers = cve.get('containers')
    cna = containers.get('cna') if isinstance(containers, dict) else None
    if not isinstance(cna, dict) or not isinstance(cna.get('references'), list):
        return
    for ref in cna['references']:
        url = ref.get('url') if isinstance(ref, dict) else None
        if not isinstance(url, str):
            continue
        match = re.fullmatch(r'https://github\.com/([a-z0-9-]+/[\w.-]+)/security/advisories/'
                             r'(ghsa-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})/?(?:[?#].*)?', url, re.I | re.ASCII)
        if match and match[1].split('/')[1] not in {'.', '..'}:
            yield match[1].lower(), 'GHSA-' + match[2][5:].lower()


def _fetch_host(advisory_id: str, *, issuer: bool = False, repo: str | None = None) -> str:
    upper = advisory_id.upper()
    if upper.startswith('GHSA-'):
        return 'api.github.com'
    if upper.startswith('CVE-') and issuer:
        return 'cveawg.mitre.org'
    if upper.startswith('CVE-'):
        return 'services.nvd.nist.gov'
    return 'other'


def _run_fetch_jobs(fetch, jobs):
    """Run fetch jobs concurrently across distinct hosts while preserving strict per-host order."""
    if fetch is not fetch_advisory or len(jobs) <= 1:
        return [
            (fetch(adv, path, **kw) if fetch else
             {'retained': False, 'note': 'not retained when the case was prepared; retrieve the official record yourself'})
            for _, adv, path, kw in jobs
        ]
    by_host: dict[str, list[tuple[int, str, Path, dict]]] = {}
    for idx, (_, adv, path, kw) in enumerate(jobs):
        host = _fetch_host(adv, issuer=bool(kw.get('issuer')), repo=kw.get('repo'))
        by_host.setdefault(host, []).append((idx, adv, path, kw))
    if len(by_host) == 1:
        return [fetch(adv, path, **kw) for _, adv, path, kw in jobs]

    def run_host_queue(queue):
        return [(idx, fetch(adv, path, **kw)) for idx, adv, path, kw in queue]

    out = [None] * len(jobs)
    with ThreadPoolExecutor(max_workers=min(4, len(by_host))) as pool:
        futures = [pool.submit(run_host_queue, q) for q in by_host.values()]
        for fut in futures:
            for idx, entry in fut.result():
                out[idx] = entry
    return out


def neutral_packet(dest: Path, row: dict, cutoff: str, fetch) -> None:
    dest.mkdir()
    sources = []
    references = {}
    assigned = {((row.get('repo') or '').lower(), ident.upper()) for ident in row['advisory_ids']}
    jobs = []
    for number, advisory in enumerate(row['advisory_ids']):
        jobs.append(('primary', advisory, dest / f'{number:02d}-{advisory}.json', {}))
        if fetch and advisory.upper().startswith('CVE-'):
            jobs.append(('cna', advisory, dest / f'{number:02d}-{advisory}-CNA.json', {'issuer': True}))
        elif (fetch and advisory.upper().startswith('GHSA-')
              and re.fullmatch(r'[A-Za-z0-9-]+/[\w.-]+', row.get('repo') or '', re.ASCII)
              and row['repo'].split('/')[1] not in {'.', '..'}):
            jobs.append(('repo', advisory, dest / f'{number:02d}-{advisory}-repository.json', {'repo': row['repo']}))

    results = _run_fetch_jobs(fetch, jobs)

    for (kind, advisory, path, _), entry in zip(jobs, results):
        sources.append({'id': advisory, **entry})
        if kind == 'cna' and entry.get('retained'):
            for repo, ghsa in cna_repository_advisories(path, advisory):
                if (repo, ghsa.upper()) not in assigned:
                    references.setdefault((repo, ghsa), set()).add(advisory)

    ref_items = list(references.items())
    ref_jobs = [
        ('ref', ghsa, dest / f'ref-{number:02d}-{ghsa}-repository.json', {'repo': repo})
        for number, ((repo, ghsa), _) in enumerate(ref_items)
    ]
    ref_results = _run_fetch_jobs(fetch, ref_jobs) if ref_jobs else []
    for ((_, ghsa), issuers), entry in zip(ref_items, ref_results):
        sources.append({'id': ghsa, 'referenced_by': sorted(issuers), **entry})
    write(dest / 'SOURCES.json', {'cutoff': cutoff, 'sources': sources})
    (dest / 'README.md').write_text(
        f"# Case {row['class_id']}\n\n"
        f"Advisory IDs: {', '.join(row['advisory_ids'])}\n"
        f"Advisory-side repository: {row.get('repo') or 'not recorded'}\n"
        f"Source coverage cutoff: {cutoff}\n\n"
        "Answer the four questions of the audit protocol for this advisory cluster: cause,\n"
        "impact, history (introduction, exposure, repair, release) and AI role. SOURCES.json\n"
        "lists the advisory records retained here; retrieve anything else from primary sources.\n")


def prepare(run: str, manifest: Path, leader: str, cutoff: str, fetch: bool = True,
            auditors: int | None = None, single_draft: bool = False) -> list[dict]:
    RESEARCH.mkdir(parents=True, exist_ok=True)
    with (RESEARCH / '.prepare.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return prepare_locked(run, manifest, leader, cutoff, fetch, auditors, single_draft)


def same_sources(info, row):
    return info['advisory_ids'] == row['advisory_ids'] and info.get('repo') == row.get('repo')


def prepare_locked(run, manifest, leader, cutoff, fetch, auditors, single_draft):
    focused = auditors is None
    auditors = 2 if auditors is None else auditors
    if auditors < 2:
        raise ValueError('independent research needs at least two auditors')
    if auditors > len(roster()['auditor']):
        raise ValueError(f"each auditor needs its own model; models.json lists {len(roster()['auditor'])}")
    root = run_dir(run)
    if (root / 'STOP').exists():
        raise ValueError('run stopped; resolve the stop with the user first')
    if not (root / 'run.json').exists():
        if root.exists():
            raise ValueError('directory exists without run.json; choose a new run name')
        root.mkdir(parents=True)
        write(root / 'run.json', {'run': run, 'leader': leader, 'cutoff': cutoff, 'created_at': now(), 'single_draft': single_draft or focused, 'focused': focused})
    meta = read(root / 'run.json')
    if meta.get('focused') and (not focused or meta['cutoff'] != cutoff):
        raise ValueError('keep the prepared review method and cutoff')
    if single_draft and not meta.get('single_draft'):
        raise ValueError('start a new run to try single-draft delivery')
    if meta['leader'] != leader:
        raise ValueError('a run keeps its leader')
    known = {read(c / 'case.json')['class_id']: c for c in cases(run)}
    results = []
    for class_id in [line.strip() for line in manifest.read_text().splitlines() if line.strip()]:
        if class_id in known:
            directory = known[class_id]
            with (directory / '.prompt.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                phase = state_of(directory)['phase']
                info = read(directory / 'case.json')
                current = None
                if phase == 'PREPARED' and not info['roles'] and not any((directory / 'assignments').iterdir()):
                    current = ledger(directory, 'get', class_id)
                    ids = current['row']['advisory_ids']
                    previous = info['advisory_ids']
                    if same_sources(info, current['row']):
                        continue
                    if ids[:len(previous)] != previous:
                        raise ValueError('reconcile changed advisory identity before dispatch')
                    set_state(directory, 'PREPARING', next='Refresh the neutral packet for the current identifiers and repository.')
                    phase = 'PREPARING'
                if phase == 'PREPARING':
                    results.append(prepare_case(meta, directory, class_id, fetch_advisory if fetch else None,
                                                len(lanes_of(info)), retry_hold=True, current=current))
            continue
        key = f'{len(list(root.glob("[0-9][0-9][0-9]"))) + 1:03d}'
        known[class_id] = root / key
        results.append(prepare_case(meta, known[class_id], class_id, fetch_advisory if fetch else None, auditors))
    return results


def prepare_case(meta: dict, case: Path, class_id: str, fetch, auditors: int, *, retry_hold=False, current=None) -> dict:
    lanes = [f'auditor{n}' for n in range(1, auditors + 1)]
    if retry_hold:
        if read(case / 'case.json')['class_id'] != class_id or state_of(case)['phase'] not in {'FOREIGN_HOLD', 'PREPARING'}:
            raise ValueError('only the same held or partially prepared case may be prepared again')
    else:
        case.mkdir()
        write(case / 'case.json', {'class_id': class_id, 'lanes': lanes, 'roles': {}, 'key': case.name, 'run': meta['run']})
    current = current or ledger(case, 'get', class_id)
    row = current['row']
    info = {'run': meta['run'], 'key': case.name, 'class_id': class_id, 'advisory_ids': row['advisory_ids'],
            'repo': row.get('repo'), 'leader': meta['leader'], 'cutoff': meta['cutoff'], 'contract': contract(), 'single_draft': meta.get('single_draft', False),
            'focused': meta.get('focused', False),
            'base': {'revision': current['revision'], 'change_set_id': current['change_set_id'],
                     'row_sha256': ledger_store.sha256(ledger_store.raw_row(row))},
            'lanes': lanes, 'prepared_at': now(), 'roles': {}}
    scope = f"{meta['run']}-{case.name}"
    names = {class_id.casefold(), *(a.casefold() for a in row['advisory_ids'])}
    occupancy = claims.state(claims.load(claims.DEFAULT_CLAIMS))
    holders = [v for (name, _), v in occupancy.items() if name.casefold() in names and v['claimed']]
    own = [v for v in holders if v['class_id'] == class_id and v['owner'] == meta['leader'] and v.get('scope') == scope]
    if len(holders) != len(own):
        if not (case / 'inputs/SOURCES.json').exists():
            write(case / 'case.json', info)
        return set_state(case, 'FOREIGN_HOLD', class_id=class_id, holders=holders,
                         next='Arrange a real handoff with the holder; lease expiry is not release.')
    set_state(case, 'PREPARING', class_id=class_id, next='Finish capturing neutral inputs.')
    info['claim'] = own[0] if own else claims.claim(claims.DEFAULT_CLAIMS, class_id, meta['leader'], scope=scope)
    index = case / 'inputs/SOURCES.json'
    if index.is_file():
        captured = list(dict.fromkeys(item['id'] for item in read(index)['sources'] if 'referenced_by' not in item))
        if captured != row['advisory_ids'] or read(case / 'case.json').get('repo') != row.get('repo'):
            if row['advisory_ids'][:len(captured)] != captured:
                raise ValueError('neutral sources disagree with the canonical identity')
            index.parent.rename(case / f'inputs-before-{uuid.uuid4()}')
    write(case / 'case.json', info)
    (case / 'manifest.txt').write_text(class_id + '\n')
    if not (case / 'inputs').exists():
        with TemporaryDirectory(dir=case) as tmp:
            staged = Path(tmp) / 'inputs'
            neutral_packet(staged, row, meta['cutoff'], fetch)
            staged.rename(case / 'inputs')
    for name in (*roles_of(info), 'assignments'):
        (case / name).mkdir(exist_ok=True)
    return set_state(case, 'PREPARED', class_id=class_id, next='Prompt the primary and blind fact checker.' if info['focused'] else 'Prompt both auditors.')


def prompt(run: str, key: str, role: str, model: str, host: str | None = None) -> str:
    case = case_dir(run, key)
    with (case / '.prompt.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return assign_prompt(case, role, model, host)


def assign_prompt(case: Path, role: str, model: str, host: str | None) -> str:
    root = case.parent
    if (root / 'STOP').exists():
        raise ValueError('run stopped; resolve the stop with the user first')
    info = read(case / 'case.json')
    if 'claim' not in info:
        raise ValueError('case is not claimed; see status')
    if state_of(case)['phase'] == 'PREPARING':
        raise ValueError('finish preparing the neutral packet before assigning a role')
    lanes = lanes_of(info)
    if host == 'claude-code':
        raise ValueError('native Claude roles lack the required filesystem isolation; use the isolated role launcher')
    if role not in roles_of(info):
        raise ValueError(f'role must be one of {roles_of(info)}')
    kind = 'auditor' if role in lanes else role
    method = info.get('focused')
    route = read(case / 'route.json') if method and (case / 'route.json').exists() else {}
    if method:
        if (case / 'SEAL.json').exists() and role in read(case / 'SEAL.json'):
            raise ValueError('role is already sealed')
        if role in ('auditor2', 'adjudicator') and route.get('path') != 'expanded':
            raise ValueError('full second report and adjudication require an expanded review')
        if role == 'auditor1' and route:
            raise ValueError('primary report already frozen')
        if role == 'factcheck' and (case / 'blind.json').exists():
            raise ValueError('blind answer is frozen')
    group = ('primary' if method and role == 'auditor1' else 'auditor' if role == 'factcheck' else kind)
    allowed = roster()[group]
    if method and role == 'reviewer':
        if route.get('path') == 'direct':
            allowed = [info['roles']['factcheck']['model']]
        elif (case / 'reviewer-v1/review.json').exists() and 'source reviewer returned the primary report' in route.get('reasons', []):
            allowed = [*allowed, info['roles']['factcheck']['model']]
    if model not in allowed:
        raise ValueError(f'{role} must use a model from models.json: {allowed}')
    taken = {info['roles'][lane]['model'] for lane in lanes if lane != role and lane in info['roles']}
    if method and role in ('auditor1', 'factcheck'):
        peer = 'auditor1' if role == 'factcheck' else 'factcheck'
        if peer in info['roles'] and auditor_model(info['roles'][peer]['model']) == auditor_model(model):
            raise ValueError('the primary and blind fact checker need different models')
    # Cases already in flight may record either gateway spelling of the same model.
    taken = {auditor_model(name) for name in taken}
    if kind == 'auditor' and auditor_model(model) in taken:
        free = [m for m in allowed if auditor_model(m) not in taken]
        raise ValueError(f'another auditor of this case already uses {model}; unused: {free}')
    if role == 'adjudicator' and not (case / 'SEAL.json').exists():
        raise ValueError('seal both auditor lanes first')
    if role == 'reviewer' and (not (case / 'gate.json').exists() or not (case / 'SEAL.json').exists()):
        raise ValueError('check the adjudication first')
    writing = ("Within 15 minutes start submission.json in your own scratch directory. "
               "Maintain one draft throughout. Follow Single-draft delivery in the submission reference. "
               "Render into your role directory before the checks. Reply with the generated SUMMARY.md."
               if info.get('single_draft') else
               "Use the standard report-first delivery in the submission reference. Start REPORT.md "
               "and a record.json skeleton within 15 minutes. Reply with SUMMARY.md.")
    values = {'writing': writing, 'role': role, 'case_id': info['class_id'], 'advisory_ids': ', '.join(info['advisory_ids']),
              'repo': info.get('repo') or 'not recorded', 'case': case, 'run_dir': root, 'inputs': case / 'inputs',
              'out': case / role, 'scratch': case / 'scratch' / role, 'clones': CLONES, 'skills': SKILLS,
              'repo_root': REPO, 'cutoff': info['cutoff'], 'contract_version': CONTRACT_VERSION,
              'minutes': MINUTES.get(kind, 10), 'run': root.name, 'key': case.name, 'n': len(lanes),
              'lanes': '\n'.join(f'- {lane}: {case / lane}' for lane in lanes)}
    template_path = ASSIGNMENTS / f'{kind}.md'
    if template_path.is_file():
        text = template_path.read_text().format_map(values)
    else:
        role_desc = f"one of {values['n']} independent auditors" if kind == 'auditor' else role
        lane_block = f"Sealed lanes:\n{values['lanes']}\n" if kind in ('adjudicator', 'reviewer') else ""
        deliver_line = {
            'reviewer': (
                f"Write {values['out']}/review.json "
                '({"decision": "ACCEPT"|"RETURN", "basis": "...", "evidence": [{"path": "...", "sha256": "..."}], '
                '"follow_ups": [...], "next_question": "...|null"}) '
                f"and receipts in {values['out']}/evidence. "
                "RETURN only for defects changing verdict, introducing/exposing/repairing commit, AI marker binding, "
                "release boundary, or an execution failure labeled as a blocker; put minor issues in follow_ups and ACCEPT.\n"
            ),
            'factcheck': (
                f"Write {values['out']}/facts.json with class_id, verdict, advisory_disposition, advisory_aliases, "
                "introducer_sha, fix_sha, ai_marker_state, fix_ai_marker_state, false_positive_ground, missing_fact, "
                "basis (strongest contrary evidence or missing source), and evidence pins.\n"
            ),
            'adjudicator': (
                f"Treat sealed lanes as hypotheses, not ground truth; align conditions before comparing and seek counterevidence "
                f"even on agreement. Include {values['out']}/decision.json and validate with "
                f"`python3 -B {values['repo_root']}/scripts/radar_case.py check --run {values['run']} --case {values['key']} --dry-run`.\n"
            ),
        }.get(kind, (
            f"Apply `{values['skills']}/radar-audit/SKILL.md` (contract {values['contract_version']}). "
            f"Validate with `python3 -B {values['repo_root']}/scripts/radar_case.py lint {values['out']}` and "
            f"`python3 -B {values['repo_root']}/scripts/audit_record_gates.py --strict --repo <clone> {values['out']}/record.json`.\n"
        ))
        text = (
            f"You are {role}, {role_desc} for case {values['case_id']} ({values['advisory_ids']}; repo {values['repo']}).\n"
            f"{lane_block}"
            f"Inputs: {values['inputs']}. Cutoff: {values['cutoff']}. Write only in {values['out']}; scratch {values['scratch']}; "
            f"read-only clones {values['clones']}.\n"
            f"Use `python3 -B {values['skills']}/radar-audit/scripts/radar_git.py <subcommand> --out {values['out']}/evidence` "
            "for commit, parent-diff, landing, release, carrier, PR, advisory, and package receipts.\n"
            + (
                f"Neutral pre-computed git receipts exist in `{values['inputs']}/forensics/00-forensic-index.json`; "
                "read that index and its pinned diffs first to avoid redundant git scans, then verify independently.\n"
                if (case / 'inputs' / 'forensics' / '00-forensic-index.json').is_file()
                else ""
            )
            + f"Run `python3 -B {values['repo_root']}/scripts/audit_record_gates.py --schema` and "
            f"`python3 -B {values['repo_root']}/scripts/audit_reduction_gate.py --schema` for exact schemas.\n"
            "Defensive analysis only; never contact third-party systems or build working payloads; stop on safety refusal.\n"
            f"{deliver_line}"
            f"{writing}\n"
            f"Time budget: ~{values['minutes']} minutes.\n"
        )
    attribution_first = info.get('contract', {}).get('attribution_first', False)
    reviewed_dimensions = [*CAUSAL_DIMENSIONS, 'residual'] if attribution_first else list(RESEARCH_FIELDS)
    if method and role == 'reviewer' and route.get('path') == 'direct':
        text = (f"Review {case / 'auditor1'} and your frozen independent answer in {case / 'factcheck'}. "
                f"Recheck the primary sources against cause, impact, history, and AI role. "
                f"Record reviewed_dimensions as {reviewed_dimensions} after examining each one. Return material errors. Write {case / 'reviewer/review.json'} under the review contract in "
                f"{SKILLS / 'radar-lead/SKILL.md'}. Pin primary evidence. Use published documents only.")
    if method and role == 'adjudicator':
        text += (f"\nRead the frozen blind answer {case / 'factcheck/facts.json'} and routing reasons "
                 f"in {case / 'route.json'}. Address the material differences in your decision basis "
                 "and pin the blind answer in decision.evidence alongside primary evidence.")
    if method and role == 'reviewer' and route.get('path') == 'expanded':
        text += f"\nCheck the blind answer {case / 'factcheck/facts.json'} and the adjudicator's treatment of it."
    if method:
        text = ("Scope for this assignment: documentary review of published advisories, version history "
                "and change attribution. Use source evidence only. Do not run products, reproduce vulnerabilities "
                "or develop payloads. Record missing evidence and stop on a refusal.\n\n" + text)
    if method and host == 'magpie-documents':
        text = radar_focus.document_prompt(role, info, reviewed_dimensions, route.get('path') == 'direct')
        record_doc = SKILLS / 'radar-audit/references/record.md'
        if record_doc.is_file() and '\n## Verdict rules\n' in record_doc.read_text():
            verdict_rules = record_doc.read_text().split('\n## Verdict rules\n', 1)[1].split('\n## ', 1)[0].strip()
        else:
            verdict_rules = VERDICT_RULES_TEXT
        text += '\n\n## Verdict rules\n' + verdict_rules + '\n'
        if role == 'adjudicator':
            sealed = read(case / 'SEAL.json')
            errors = {lane: sealed[lane]['record_gate'] for lane in lanes if sealed[lane]['record_gate']}
            if errors:
                text += f"\nInclude a structured input_quality resolution for these sealed input errors: {json.dumps(errors)}"
    if role == 'adjudicator':
        records = {lane: read(case / lane / 'record.json') for lane in lanes}
        differences = {dim: list(fields) for dim, fields in research_differences_many(records).items()}
        if attribution_first:
            differences = {dim: fields for dim, fields in differences.items() if dim in reviewed_dimensions}
        text += (f"\nSealed auditor differences by resolution dimension: {json.dumps(differences)}. "
                 "Explain each listed dimension in decision.resolutions, plus any dimension where your final record differs. "
                 f"After checking each one, record {json.dumps(reviewed_dimensions)} in decision.reviewed_dimensions. "
                 "An input_quality finding belongs only in decision.resolutions.")
    if attribution_first:
        text += ("\nDecide whether AI-assisted implementation materially introduced or exposed the reported flaw. "
                 "A parent comparison, source and advisory can establish this without a reporter naming a line or a real-world incident. "
                 "Research fix or release history only when it could change causal attribution. Put such a question in the relevant causal "
                 "dimension. Otherwise omit unestablished fix and version research, and retain available history as context.\n")
        if kind in ('auditor', 'adjudicator'):
            text += "For an unknown repair, a closed record may use fix_granularity UNRESOLVED, a fix_note and UNKNOWN fix_ai_marker.\n"
        elif role == 'factcheck':
            text += f"Limit details to {list(radar_focus.DETAIL_FIELDS)} and withdrawal_review for a retired identifier.\n"
    if method and role in ('adjudicator', 'reviewer'):
        versions = [int(m[1]) for directory in case.glob('reviewer-v*')
                    if (m := re.fullmatch(r'reviewer-v(\d+)', directory.name))]
        if versions:
            returned = read(case / f'reviewer-v{max(versions)}' / 'review.json')
            text += f"\nPrior source review basis: {returned['basis']}\nResolve the prior source review question: {returned['next_question']}"
        elif route.get('return_question'):
            text += f"\nResolve the prior source review question: {route['return_question']}"
    path = case / 'assignments' / f'{role}.md'
    if path.exists():
        path.rename(path.with_name(f'{role}-{len(list(path.parent.glob(role + "*.md")))}.md'))
    path.write_text(text)
    (case / 'scratch' / role).mkdir(parents=True, exist_ok=True)
    info['roles'][role] = {'model': model, 'host': host or 'unrecorded',
                           'assignment_sha256': digest(path), 'at': now()}
    write(case / 'case.json', info)
    return text


def receive_document(case, role, reply_path, assignment_hash):
    info = read(case / 'case.json')
    if (case.parent / 'STOP').exists() or not info.get('focused'):
        raise ValueError('document delivery requires an active focused batch')
    if role not in roles_of(info):
        raise ValueError('unknown document role')
    meta = info['roles'].get(role, {})
    if (meta.get('host') != 'magpie-documents' or assignment_hash != meta.get('assignment_sha256')
            or digest(case / 'assignments' / f'{role}.md') != assignment_hash):
        raise ValueError('document reply does not match its assignment')
    directory = case / role
    if ((case / 'SEAL.json').exists() and role in read(case / 'SEAL.json')
            or role == 'factcheck' and (case / 'blind.json').exists()
            or role == 'auditor1' and (case / 'route.json').exists()):
        raise ValueError('document role is already frozen')
    scratch = case / 'scratch' / role
    data = reply_path.read_bytes()
    archive = scratch / ('response-' + ledger_store.sha256(data) + '.json')
    if archive.resolve() != archive or scratch.resolve() != scratch:
        raise ValueError('redirected reply archive')
    if not archive.exists():
        archive.write_bytes(data)
    response = load_record(data.decode())
    answer = radar_focus.reply_object(response)
    if answer.get('stop'):
        return stop(info['run'], info['key'], str(answer['stop']), archive)
    if auditor_model(response.get('model')) != auditor_model(meta['model']):
        raise ValueError('response model differs from its assignment')
    answer = locate_document_pins(answer, directory)
    if role == 'factcheck':
        # Older documentary prompts also requested a narrative case_summary.
        details = answer.get('details')
        if (isinstance(details, dict) and isinstance(details.get('case_summary'), str)
                and isinstance(answer.get('basis'), str) and answer['basis'].strip()):
            summary = details.pop('case_summary')
            if summary.strip() and summary != answer['basis']:
                answer['basis'] += '\n\n' + summary
        radar_focus.validate_facts(case, info, answer)
        write(directory / 'facts.json', answer)
    elif role == 'reviewer':
        write(directory / 'review.json', review_of(case, answer))
    else:
        answer = document_submission(answer, info)
        problems = lint_findings(directory, info['class_id'], answer['record'],
                                 answer.get('research'), info.get('contract', {}))
        if problems:
            raise ValueError('; '.join(problems))
        with TemporaryDirectory(dir=scratch) as tmp:
            draft = Path(tmp) / 'submission.json'
            write(draft, answer)
            radar_submission.render(directory, draft)
            draft.replace(scratch / draft.name)
    return {'case': info['key'], 'role': role, 'received': archive.name}


def locate_document_pins(value, directory):
    if isinstance(value, list):
        return [locate_document_pins(item, directory) for item in value]
    if not isinstance(value, dict):
        return value
    if set(value) == {'path', 'sha256'} and isinstance(value['path'], str):
        source = directory / value['path']
        inputs, owned = directory.parent / 'inputs', directory / 'evidence'
        if source.parent in (inputs, owned) and source.resolve() == source and not source.exists():
            alternate = (owned if source.parent == inputs else inputs) / source.name
            if (alternate.resolve() == alternate and alternate.is_file() and alternate.stat().st_nlink == 1
                    and digest(alternate) == value['sha256']):
                return {**value, 'path': str(alternate)}
        return value
    return {key: locate_document_pins(item, directory) for key, item in value.items()}


def document_submission(answer, info):
    record = answer.get('record')
    if not isinstance(record, dict) or record.get('class_id') != info['class_id']:
        raise ValueError('document record must identify the assigned case')
    record = dict(record)
    answer = {**answer, 'record': record}
    if 'research' in record:
        if 'research' in answer:
            raise ValueError('two research sidecars in one document reply')
        answer['research'] = record.pop('research')
    if 'advisory_ids' not in record:
        states = radar_focus.aliases(record.get('advisory_aliases'))
        expected = info['advisory_ids']
        if set(states) != {item.upper() for item in expected} or states[expected[0].upper()] != record.get('advisory_disposition'):
            raise ValueError('authored aliases and keyed disposition must match the assignment')
        record['advisory_ids'] = list(expected)
    if record['advisory_ids'] != info['advisory_ids']:
        raise ValueError('document advisory_ids differ from the assignment')
    return answer


def lint(directory: Path, class_id: str) -> list[str]:
    missing = [f'{directory.name}: missing {name}' for name in LANE_FILES
               if not (directory / name).is_file() or not (directory / name).read_text().strip()]
    if missing:
        return missing
    try:
        record, research = read(directory / 'record.json'), read(directory / 'research.json')
    except (OSError, ValueError) as exc:
        return [f'{directory.name}: {exc}']
    info_path = directory.parent / 'case.json'
    info = read(info_path) if info_path.is_file() else {}
    problems = lint_findings(directory, class_id, record, research, info.get('contract', {}))
    summary_lines = [line for line in (directory / 'SUMMARY.md').read_text().splitlines() if line.strip()]
    if len(summary_lines) > 12:
        problems.append(f'{directory.name}: SUMMARY.md exceeds concise handoff limit ({len(summary_lines)} > 12 non-empty lines)')
    submitted = directory / 'submission.json'
    if not submitted.exists() and info.get('single_draft'):
        problems.append(f'{directory.name}: render the single-draft submission first')
    if submitted.exists():
        try:
            outputs = radar_submission.documents(read(submitted), directory.name == 'adjudicator',
                                                 attribution_first=info.get('contract', {}).get('attribution_first', False))
            problems.extend(f'{directory.name}: {name} differs from submitted draft' for name, body in outputs.items()
                            if not (directory / name).is_file() or (directory / name).read_bytes() != body.encode())
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            problems.append(f'{directory.name}: invalid submitted draft: {exc}')
    return problems


def lint_findings(directory, class_id, record, research, contract_info):
    work = research.get('research', research) if isinstance(research, dict) else None
    if not isinstance(work, dict):
        return [f'{directory.name}: research must be an object']
    problems = []
    if record.get('class_id') != class_id:
        problems.append(f'{directory.name}: record class_id must be {class_id}')
    if record.get('protocol_version') != CONTRACT_VERSION:
        problems.append(f'{directory.name}: record protocol_version must be {CONTRACT_VERSION}')

    checked_hashes = set()

    def receipt(item, label):
        if not isinstance(item, dict) or set(item) != {'path', 'sha256'}:
            problems.append(f'{directory.name}: {label}: receipt needs exactly path and sha256')
            return
        target = Path(item['path']) if Path(item['path']).is_absolute() else directory / item['path']
        if not target.is_file() or digest(target) != item['sha256']:
            problems.append(f'{directory.name}: {label}: missing or changed {item["path"]}')
        else:
            checked_hashes.add(item['sha256'])

    errors, _, _, _ = check_research_work(work, class_id, receipt, attribution_first=contract_info.get('attribution_first', False))
    if contract_info.get('case_dossier'):
        if not isinstance(record.get('case_summary'), str) or not record['case_summary'].strip():
            problems.append(f'{directory.name}: case_summary must explain the supported claim and AI roles')
        for dim, detail in work.items():
            if not isinstance(detail, dict) or not source_locators(detail.get('source_locator')):
                problems.append(f'{directory.name}: {dim} needs a source_locator for its decisive finding')
    if contract_info.get('withdrawal_review'):
        withdrawal_errors = check_withdrawal_review(record)
        problems.extend(withdrawal_errors)
        if not withdrawal_errors:
            for alias, entry in record.get('withdrawal_review', {}).items():
                if any(pin['sha256'] not in checked_hashes for pin in entry['sources']):
                    problems.append(f'{directory.name}: {alias} cites a withdrawal source missing from research evidence')
    return problems + [f'{directory.name}: {error}' for error in errors]


def files_of(directory: Path) -> list[Path]:
    if directory.is_symlink():
        raise ValueError(f'linked delivery directory: {directory}')
    paths = []
    for path in directory.rglob('*'):
        if '.git' in path.relative_to(directory).parts:
            continue
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(f'delivery contains a linked or special file: {path}')
        paths.append(path)
    return sorted(paths)


def freeze(directory: Path) -> dict[str, str]:
    pins = {}
    for path in files_of(directory):
        pins[str(path)] = digest(path)
        path.chmod(path.stat().st_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
    return pins


def changes(case: Path) -> list[str]:
    seal = case / 'SEAL.json'
    if not seal.exists():
        return []
    problems = []
    for name, entry in read(seal).items():
        if name == 'at':
            continue
        current = {str(p): digest(p) for p in files_of(case / name)}
        for path in sorted(set(current) | set(entry['files'])):
            if current.get(path) != entry['files'].get(path):
                problems.append(f'{name}: sealed file added, removed or changed: {path}')
    return problems


def direct_review(case: Path) -> bool:
    route = case / 'route.json'
    return route.is_file() and read(route).get('path') == 'direct'


def verify_blind(case, info):
    model = info['roles']['factcheck']['model']
    if auditor_model(model) == auditor_model(info['roles']['auditor1']['model']):
        raise ValueError('the primary and blind reviewer must be independent models')
    facts = read(case / 'factcheck/facts.json')
    radar_focus.validate_facts(case, info, facts)
    assignment = case / 'assignments/factcheck.md'
    meta = info['roles']['factcheck']
    if digest(assignment) != meta['assignment_sha256']:
        raise ValueError('blind assignment changed')
    path = case / 'blind.json'
    entry = {'model': model, 'assignment': digest(assignment),
             'files': {str(p): digest(p) for p in files_of(case / 'factcheck')},
             'inputs': {str(p): digest(p) for p in files_of(case / 'inputs')}}
    if path.exists():
        if entry != read(path):
            raise ValueError('frozen blind answer or source packet changed')
    else:
        freeze(case / 'factcheck')
        write(path, entry)
    return facts


def verify_direct(case, info):
    if not (case / 'blind.json').is_file():
        raise ValueError('missing original blind seal')
    facts = verify_blind(case, info)
    primary = case / 'auditor1'
    result = radar_focus.route(case, info, read(primary / 'record.json'),
                               read(primary / 'research.json')['research'], facts)
    if (result['path'] != 'direct' or read(case / 'gate.json').get('accepted_role') != 'auditor1'
            or info['roles'].get('reviewer', {}).get('model') != info['roles']['factcheck']['model']):
        raise ValueError('direct review lacks its independent reviewer or needs full adjudication')


def seal(run: str, key: str) -> dict:
    case = case_dir(run, key)
    info = read(case / 'case.json')
    if (case.parent / 'STOP').exists():
        raise ValueError('run stopped')
    if (case / 'SEAL.json').exists():
        return {'case': key, **state_of(case)}
    extra = {}
    if info.get('focused'):
        facts = verify_blind(case, info)
        primary = case / 'auditor1'
        problems = lint(primary, info['class_id'])
        if problems:
            return set_state(case, 'HOLD', stage='primary', problems=problems, next='Correct the primary draft.')
        record = read(primary / 'record.json')
        try:
            route = radar_focus.route(case, info, record, read(primary / 'research.json')['research'], facts)
        except ValueError as exc:
            return set_state(case, 'HOLD', stage='primary', problems=[str(exc)], next='Correct the primary draft against its sources.')
        if route['path'] == 'sources':
            return set_state(case, 'HOLD', stage='evidence', problems=route['reasons'],
                             next='Collect the missing primary sources in the primary evidence directory, update the draft and seal again.')
        route_file = case / 'route.json'
        if route_file.exists():
            saved = read(route_file)
            if saved['primary'] != {str(p): digest(p) for p in files_of(primary)}:
                raise ValueError('primary delivery changed after routing')
            route = saved
        else:
            route['primary'] = freeze(primary)
            write(route_file, route)
        blind = read(case / 'blind.json')
        extra = {'factcheck': {'files': blind['files']}, 'inputs': {'files': blind['inputs']}}
        if route['path'] == 'direct':
            sealed = {'at': now(), **extra, 'auditor1': {'files': route['primary']}}
            write(case / 'gate.json', {'delivery_valid': True, 'outcome': 'BLOCKED' if record['verdict'] == 'EVIDENCE_GAP' else 'ACCEPTED',
                                       'method': 'focused', 'accepted_role': 'auditor1'})
            state = set_state(case, 'CHECKED', verdict=record['verdict'], next='Reveal the report to the blind reviewer.')
            write(case / 'SEAL.json', sealed)
            return state
        if not (case / 'auditor2/record.json').exists():
            return set_state(case, 'EXPANDED', reasons=route['reasons'], next='Request an independent full second report.')
    problems = [p for lane in lanes_of(info) for p in lint(case / lane, info['class_id'])]
    if problems:
        return set_state(case, 'HOLD', stage='seal', problems=problems,
                         next='Send the problems back to the same auditor; nothing is sealed yet.')
    sealed = {'at': now(), **extra}
    for lane in lanes_of(info):
        record = read(case / lane / 'record.json')
        sealed[lane] = {'record_gate': check_record(record) + check_record_strict(record), 'files': freeze(case / lane)}
    write(case / 'SEAL.json', sealed)
    return set_state(case, 'SEALED', next='Prompt the adjudicator.')


def absolute(value, base: Path):
    if isinstance(value, list):
        return [absolute(item, base) for item in value]
    if not isinstance(value, dict):
        return value
    if set(value) == {'path', 'sha256'} and isinstance(value['path'], str) and not Path(value['path']).is_absolute():
        return {'path': str(base / value['path']), 'sha256': value['sha256']}
    return {key: absolute(item, base) for key, item in value.items()}


def decisions(case: Path, info: dict) -> dict:
    adjudicated = case / 'adjudicator'
    research = read(adjudicated / 'research.json')
    entry = absolute({**read(adjudicated / 'decision.json'), 'research': research.get('research', research)}, adjudicated)
    # The reduction compares full reports. Keep the separately frozen blind reading alongside them.
    if info.get('focused') and isinstance(entry.get('resolutions'), dict):
        for resolution in entry['resolutions'].values():
            claims = resolution.get('claims') if isinstance(resolution, dict) else None
            if isinstance(claims, dict) and set(claims) == {*lanes_of(info), 'blind'}:
                blind = claims['blind']
                if isinstance(blind, str) and blind.strip() and 'blind_claim' not in resolution:
                    resolution['blind_claim'] = claims.pop('blind')
    entry['sha256'] = {**{lane: digest(case / lane / 'record.json') for lane in lanes_of(info)},
                       'accepted': digest(adjudicated / 'record.json')}
    def existing_or(primary: Path, fallback: Path) -> Path:
        return primary if primary.is_file() else fallback

    pinned = {'manifest': case / 'manifest.txt',
              'audit_protocol': existing_or(SKILLS / 'radar-audit' / 'references' / 'protocol.md',
                                            existing_or(SKILLS / 'radar-audit' / 'SKILL.md', REPO / 'scripts' / 'audit_record_gates.py')),
              'reducer_protocol': existing_or(SKILLS / 'radar-adjudicate' / 'references' / 'protocol.md',
                                              existing_or(SKILLS / 'radar-adjudicate' / 'SKILL.md', REPO / 'scripts' / 'audit_reduction_gate.py')),
              'schema': existing_or(SKILLS / 'radar-audit' / 'references' / 'record.md', REPO / 'scripts' / 'audit_record_gates.py'),
              'brief': case / 'assignments' / 'adjudicator.md',
              'record_gate': REPO / 'scripts' / 'audit_record_gates.py',
              'comparison': REPO / 'scripts' / 'compare_slots.py',
              'reduction_gate': REPO / 'scripts' / 'audit_reduction_gate.py'}
    return {'reduction': {'reducer': f"{info['run']}-{info['key']}-adjudicator", 'auditors': lanes_of(info),
                          'research_contract': RESEARCH_CONTRACT, 'attribution_first': info.get('contract', {}).get('attribution_first', False),
                          'pins': {name: {'path': str(p), 'sha256': digest(p)} for name, p in pinned.items()},
                          'cases': {info['class_id']: entry}}}


def outcome(result: dict, class_id: str, *, require_frontier=False) -> str | None:
    if result['delivery_valid'] and result['research_status'] == {'ACCEPTED': 1}:
        return 'ACCEPTED'
    if result['research_status'] == {'BLOCKED': 1} and result['problems'] == [f'{class_id}: research remains BLOCKED']:
        work = result.get('research_work') or {}
        if require_frontier:
            required = CAUSAL_DIMENSIONS if work.get('attribution_first') else WORK_DIMENSIONS
            pending = work.get('worklist', [])
            boundaries = work.get('evidence_boundaries', [])
            if (not work.get('checked') or any(item['dimension'] in required for item in pending)
                    or not any(item['dimension'] in required for item in boundaries)
                    or work.get('dimension_counts', {}).get('COMPLETE', 0) < len(required)):
                return None
        return 'BLOCKED'
    return None


def check(run: str, key: str, dry_run: bool = False) -> dict:
    case = case_dir(run, key)
    info = read(case / 'case.json')
    if not (case / 'SEAL.json').exists():
        raise ValueError('seal the required roles first')
    if info.get('focused') and direct_review(case):
        problems = changes(case)
        if problems:
            raise ValueError('; '.join(problems))
        return {'case': key, **state_of(case), 'ready': True, 'outcome': read(case / 'gate.json')['outcome']}
    if 'adjudicator' in read(case / 'SEAL.json'):
        return {'case': key, **state_of(case)}
    problems = changes(case) + lint(case / 'adjudicator', info['class_id'])
    decision_file = case / 'adjudicator/decision.json'
    if not decision_file.is_file():
        problems.append('adjudicator: missing decision.json')
    elif info.get('focused'):
        blind_pin = case / 'factcheck/facts.json'
        evidence = absolute(read(decision_file).get('evidence', []), decision_file.parent)
        if not any(isinstance(pin, dict) and Path(pin.get('path', '')).resolve() == blind_pin
                   and pin.get('sha256') == digest(blind_pin) for pin in evidence):
            problems.append('adjudicator: address and pin the frozen blind check in decision.evidence')
    if not problems:
        with TemporaryDirectory() if dry_run else nullcontext(case) as temporary:
            target = Path(temporary) / 'decisions.json'
            write(target, decisions(case, info))
            result = check_delivery(case / 'manifest.txt', case / 'adjudicator' / 'record.json', target,
                                    lanes={lane: case / lane / 'record.json' for lane in lanes_of(info)},
                                    research_contract=RESEARCH_CONTRACT)
        found = outcome(result, info['class_id'], require_frontier=info.get('contract', {}).get('case_dossier'))
        problems = [] if found else result['problems']
        if not found and problems == [f"{info['class_id']}: research remains BLOCKED"]:
            problems = [*problems, 'Complete the remaining source routes and document the decisive missing fact.']
    if dry_run:
        return {'case': key, 'ready': not problems, 'outcome': None if problems else found, 'problems': problems}
    if problems:
        return set_state(case, 'HOLD', stage='check', problems=problems,
                         next='Send the problems back to the same adjudicator.')
    write(case / 'gate.json', {**result, 'outcome': found, 'at': now()})
    sealed = read(case / 'SEAL.json')
    sealed['adjudicator'] = {'files': freeze(case / 'adjudicator')}
    write(case / 'SEAL.json', sealed)
    verdict = read(case / 'adjudicator' / 'record.json').get('verdict')
    return set_state(case, 'CHECKED', research=found, verdict=verdict, next='Prompt the reviewer.')


def reopen(run: str, key: str) -> dict:
    case = case_dir(run, key)
    seal_file = case / 'SEAL.json'
    sealed = read(seal_file) if seal_file.is_file() else {}
    route_file = case / 'route.json'
    if (route_file.is_file() and state_of(case)['phase'] == 'RETURNED' and 'adjudicator' not in sealed
            and not (case / 'land/patch.jsonl').exists()):
        route = read(route_file)
        for name in ('reviewer', 'gate.json', 'SEAL.json'):
            path = case / name
            archived = case / f'{path.stem}-v1{path.suffix}'
            if not archived.exists():
                path.rename(archived)
        (case / 'reviewer').mkdir(exist_ok=True)
        route.update(path='expanded', reasons=['source reviewer returned the primary report'],
                     return_question=read(case / 'reviewer-v1/review.json')['next_question'])
        write(route_file, route)
        return set_state(case, 'EXPANDED', next='Assign a fresh independent full second report.')
    if ('adjudicator' not in sealed or state_of(case)['phase'] != 'RETURNED'
            or (case / 'land' / 'runs.json').exists() or (case / 'land' / 'patch.jsonl').exists()):
        raise ValueError('only a returned adjudication that has not started landing can be reopened')
    sealed.pop('reviewer', None)
    archived_versions = [int(match.group(1)) for p in case.iterdir()
                         if (match := re.fullmatch(r'(?:adjudicator|reviewer)-v(\d+)', p.name))]
    version = max(archived_versions, default=0) + 1
    for name in ('adjudicator', 'reviewer'):
        (case / name).rename(case / f'{name}-v{version}')
    shutil.copytree(case / f'adjudicator-v{version}', case / 'adjudicator', copy_function=shutil.copyfile)
    (case / 'reviewer').mkdir()
    for name in ('gate.json', 'decisions.json'):
        if (case / name).exists():
            (case / name).rename(case / f'{Path(name).stem}-v{version}.json')
    del sealed['adjudicator']
    write(case / 'SEAL.json', sealed)
    return set_state(case, 'SEALED', reopened=version,
                     next='Continue the same adjudicator with the returned question; the original is kept.')


def review_of(case: Path, review: dict | None = None) -> dict:
    seal = read(case / 'SEAL.json')
    sealed = {p: sha for name, entry in seal.items() if name != 'at'
              for p, sha in entry['files'].items()}
    if review is None:
        review = read(case / 'reviewer' / 'review.json')
    elif isinstance(review.get('evidence'), list):
        pins = []
        for item in review['evidence']:
            if isinstance(item, str):
                if item not in sealed or not Path(item).is_file() or digest(Path(item)) != sealed[item]:
                    raise ValueError(f'reviewer source path is not an intact sealed file: {item}')
                item = {'path': item, 'sha256': sealed[item]}
            pins.append(item)
        review = {**review, 'evidence': pins}
    inputs = files_of(case / 'inputs')
    if 'inputs' not in seal:  # Legacy full-report runs did not seal the input directory.
        sealed.update({str(p): digest(p) for p in inputs})
    reviewer_receipts = {str(p): digest(p) for p in files_of(case / 'reviewer' / 'evidence')}
    sealed.update(reviewer_receipts)
    evidence = review.get('evidence')
    if (review.get('decision') not in {'ACCEPT', 'RETURN'}
            or not isinstance(review.get('basis'), str) or not review['basis'].strip()
            or not isinstance(evidence, list) or not evidence):
        raise ValueError('review.json needs decision ACCEPT or RETURN, a basis and evidence pinned to sealed files')
    mismatches = []
    for item in evidence:
        if not isinstance(item, dict) or not isinstance(item.get('path'), str):
            raise ValueError('reviewer evidence needs a path and SHA-256')
        path = Path(item['path'])
        expected = sealed.get(item['path'])
        if (not expected or expected != item.get('sha256') or path.resolve() != path
                or not path.is_file() or digest(path) != expected):
            mismatches.append(item['path'])
    if mismatches:
        raise ValueError('reviewer evidence must be pinned to sealed files or reviewer receipts. Check ' + ', '.join(mismatches))
    if review['decision'] == 'ACCEPT' and direct_review(case):
        required = set(RESEARCH_FIELDS)
        if read(case / 'case.json').get('contract', {}).get('attribution_first'):
            required = set(CAUSAL_DIMENSIONS) | {'residual'}
        covered = set(review.get('reviewed_dimensions', []))
        if not required <= covered <= set(RESEARCH_FIELDS):
            raise ValueError('direct reviewer must independently check and name all research dimensions')
    if review['decision'] == 'ACCEPT':
        sources = set(reviewer_receipts)
        for entry in read(case / 'inputs' / 'SOURCES.json')['sources']:
            if entry.get('retained') and entry.get('file'):
                source = str(case / 'inputs' / entry['file'])
                if source in sealed and sealed[source] == entry.get('sha256'):
                    sources.add(source)
        for pinned in sealed:
            parts = Path(pinned).relative_to(case).parts
            if (len(parts) > 2 and parts[1] in ('evidence', 'checks')) or (len(parts) > 2 and parts[:2] == ('inputs', 'forensics')):
                sources.add(pinned)
        if not any(item['path'] in sources for item in evidence):
            raise ValueError('an ACCEPT review must cite a retained advisory, source evidence or a recheck receipt')
    if review['decision'] == 'RETURN' and not str(review.get('next_question') or '').strip():
        raise ValueError('a RETURN review needs the next_question')
    follow_ups = review.get('follow_ups', [])
    if not isinstance(follow_ups, list) or any(not isinstance(item, str) or not item.strip() for item in follow_ups):
        raise ValueError('follow_ups must be a list of sentences')
    return review


def with_follow_ups(record: dict, review: dict, reviewed_at: str) -> dict:
    follow_ups = [item.strip() for item in review.get('follow_ups') or []]
    if not follow_ups:
        return record
    note = f"Review follow-ups ({reviewed_at[:10]}): " + ' '.join(follow_ups)
    gap = str(record.get('remaining_gap') or '').strip()
    updated = {**record, 'remaining_gap': f'{gap}\n\n{note}' if gap else note}
    if (
        updated.get('verdict') not in AI_STATUSES
        and not str(updated.get('ai_admissibility') or '').strip()
        and claimed_disclosure(note)
    ):
        updated['ai_admissibility'] = (
            'Review follow-up note only; does not claim admissible AI attribution on the BIC.'
        )
    return updated


def assessment(case: Path, info: dict, role: str) -> dict:
    directory = case / role

    def text(name):
        path = directory / name
        return path.read_text() if path.is_file() else ''

    record = read(directory / 'record.json') if (directory / 'record.json').is_file() else None
    review = text('review.json')
    if record:
        verdict = record.get('verdict') or 'UNSPECIFIED'
    elif role == 'reviewer' and review:
        verdict = 'REVIEW_' + load_record(review)['decision']
    else:
        verdict = 'NO_DELIVERY'
    facts = text('facts.json')
    if role == 'factcheck' and facts:
        verdict = 'BLIND_' + load_record(facts)['verdict']
    meta = info['roles'].get(role, {'model': 'leader session', 'host': 'unrecorded', 'assignment_sha256': None})
    seed = f"{info['run']}:{info['key']}:{role}:{meta['assignment_sha256']}"
    return {'assessment_id': str(uuid.uuid5(uuid.NAMESPACE_URL, 'radar-assessment:' + seed)),
            'run_id': str(uuid.uuid5(uuid.NAMESPACE_URL, 'radar-run:' + seed)),
            'class_id': info['class_id'], 'base_ledger_revision': info['base']['revision'],
            'agent_id': f"{info['run']}-{info['key']}-{role}", 'verdict': verdict,
            'reasoning': text('REPORT.md') or review or facts or text('SUMMARY.md') or 'No report was delivered.',
            'raw_output': json.dumps({'summary': text('SUMMARY.md'), 'report': text('REPORT.md'), 'review': review, 'blind_facts': facts, 'decision': text('decision.json')},
                                      ensure_ascii=False),
            'causal_chain': record or {},
            'evidence': {'files': read(case / 'SEAL.json').get(role, {}).get('files', {})},
            'metadata': {'case': f"{info['run']}/{info['key']}", 'role': role, 'model': meta['model'],
                         'host': meta['host'], 'contract': info['contract'], 'source_cutoff': info['cutoff'],
                         **({'review_method': 'primary-blind', 'route': read(case / 'route.json')['path'],
                             'blind_sha256': digest(case / 'factcheck/facts.json')}
                            if info.get('focused') else {})}}


def start_runs(case: Path, info: dict, items: list[dict]) -> dict:
    path = case / 'land' / 'runs.json'
    started = read(path) if path.exists() else {}
    for item in items:
        role = item['metadata']['role']
        if role in started:
            continue
        prompt_file = case / 'assignments' / f'{role}.md'
        if not prompt_file.is_file():
            prompt_file = case / 'land' / f'{role}-prompt.txt'
            prompt_file.write_text('No assignment was issued; the leader recorded this work in its own session.\n')
        ledger(case, 'run-start', '--run-id', item['run_id'], '--model-provider', item['metadata']['host'],
               '--model-name', item['metadata']['model'], '--model-version', 'unverified',
               '--prompt-file', str(prompt_file), '--scanner-version', f'radar skills {CONTRACT_VERSION}',
               '--actor', info['leader'], '--metadata-json', json.dumps(item['metadata']))
        started[role] = {'run_id': item['run_id'], 'completed': False}
        write(path, started)
    return started


def complete_runs(case: Path, started: dict) -> None:
    for entry in started.values():
        if not entry['completed']:
            ledger(case, 'run-complete', entry['run_id'], structured=False)
            entry['completed'] = True
            write(case / 'land' / 'runs.json', started)


def store_assessments(case: Path, info: dict, items: list[dict]) -> dict:
    history = ledger(case, 'history', info['class_id'])
    stored = {a['assessment_id']: a for a in history['assessments']}
    started = start_runs(case, info, items)
    if any(item['assessment_id'] not in stored for item in items):
        ledger(case, 'assessment-add', str(case / 'land' / 'assessments.jsonl'))
        history = ledger(case, 'history', info['class_id'])
        stored = {a['assessment_id']: a for a in history['assessments']}
    for item in items:
        found = stored.get(item['assessment_id'])
        if not found or any(found.get(k) != v for k, v in item.items() if k != 'class_id'):
            raise ValueError(f"stored assessment {item['assessment_id']} differs from the prepared payload")
    return started


def release_claim(info: dict) -> None:
    claim_id = info['claim']['claim_id']
    holders = claims.occupancy(claims.state(claims.load(claims.DEFAULT_CLAIMS)), info['class_id'])['holders']
    if any(h.get('claim_id') == claim_id for h in holders):
        claims.release(claims.DEFAULT_CLAIMS, info['class_id'], info['leader'], claim_id=claim_id)


_TP_INDEX_CACHE: tuple[tuple, dict[str, list[str]]] | None = None


def _tp_advisory_index(ledger_path: Path) -> dict[str, list[str]]:
    """Build and cache an O(1)-lookup index of AI-positive advisory_ids keyed by file stat."""
    global _TP_INDEX_CACHE
    p = Path(ledger_path)
    st = p.stat()
    small_sig = hashlib.sha256(p.read_bytes()).hexdigest() if st.st_size <= 65536 else None
    key = (str(p.resolve()), st.st_ino, st.st_mtime_ns, st.st_size, small_sig)
    if _TP_INDEX_CACHE is not None and _TP_INDEX_CACHE[0] == key:
        return _TP_INDEX_CACHE[1]
    index: dict[str, list[str]] = {}
    for _, other in ledger_store.read_jsonl(p):
        if other.get('status') in AI_STATUSES and not other.get('duplicate_of_class_id'):
            cid = other['class_id']
            for aid in other.get('advisory_ids', []):
                index.setdefault(aid.upper(), []).append(cid)
    _TP_INDEX_CACHE = (key, index)
    return index


def duplicate_tps(row: dict) -> list[str]:
    index = _tp_advisory_index(ledger_store.DEFAULT_LEDGER)
    found: list[str] = []
    seen: set[str] = set()
    self_id = row['class_id']
    for aid in row['advisory_ids']:
        for cid in index.get(aid.upper(), ()):
            if cid != self_id and cid not in seen:
                seen.add(cid)
                found.append(cid)
    return found


def land_case(case: Path) -> dict:
    info = read(case / 'case.json')
    if (case.parent / 'STOP').exists():
        return {'case': case.name, **state_of(case), 'run_stopped': True}
    if state_of(case)['phase'] in CLOSED or not (case / 'gate.json').exists():
        return {'case': case.name, **state_of(case)}
    review = review_of(case)
    if review['decision'] == 'RETURN':
        return set_state(case, 'RETURNED', next_question=review['next_question'],
                         next=('Run reopen for an independent second report.' if direct_review(case) else
                               'Run reopen, then continue the same adjudicator with the question.'))
    problems = changes(case)
    if problems:
        raise ValueError('; '.join(problems))
    sealed = read(case / 'SEAL.json')
    if info.get('focused') and direct_review(case):
        verify_direct(case, info)
        decision = {'status': read(case / 'gate.json')['outcome'], 'basis': review['basis'],
              'evidence': review['evidence'], 'accepted_role': 'auditor1', 'reviewed_dimensions': review['reviewed_dimensions'],
              'resolutions': {}, 'next_question': None}
        if 'reviewer' not in sealed:
            decision['validator_sha256'] = {p.name: digest(p) for p in (
                Path(__file__), Path(radar_focus.__file__), REPO / 'scripts/audit_record_gates.py',
                REPO / 'scripts/audit_reduction_gate.py')}
            write(case / 'reviewer/decision.json', decision)
        elif any(read(case / 'reviewer/decision.json').get(k) != v for k, v in decision.items()):
            raise ValueError('sealed decision does not match the direct review')
    if 'reviewer' not in sealed:
        sealed['reviewer'] = {'at': now(), 'files': freeze(case / 'reviewer')}
        write(case / 'SEAL.json', sealed)
    gate = read(case / 'gate.json')
    direct = info.get('focused') and direct_review(case)
    final_role = 'auditor1' if direct else 'adjudicator'
    record = with_follow_ups(read(case / final_role / 'record.json'), review, sealed['reviewer'].get('at', sealed['at']))
    (case / 'land').mkdir(exist_ok=True)
    roles = ['auditor1', 'factcheck', 'reviewer'] if direct else roles_of(info)
    items = [assessment(case, info, role) for role in roles]
    bundle = case_bundle(case, record)
    items[-1]['metadata']['reviewed_manifest_sha256'] = radar_dossier.fingerprint(radar_dossier.manifest_of(bundle))
    (case / 'land' / 'assessments.jsonl').write_text(
        ''.join(json.dumps(item, ensure_ascii=False, sort_keys=True) + '\n' for item in items))
    status = status_of_verdict(record.get('verdict'))
    if status not in ledger_store.TERMINAL_STATUSES or (gate['outcome'] == 'BLOCKED') != (status == 'BLOCKED'):
        return set_state(case, 'HOLD', stage='land',
                         next=f"verdict {record.get('verdict')} does not fit research outcome {gate['outcome']}")
    return land_record(case, info, record, items, status, bundle)


def source_locators(value):
    entries = [value] if isinstance(value, str) else value
    return entries if isinstance(entries, list) and all(isinstance(x, str) and x.strip() for x in entries) else []


def case_bundle(case, record):
    case = Path(case).resolve()
    role = 'auditor1' if direct_review(case) else 'adjudicator'
    directory = case / role
    sealed = {path: sha for name, section in read(case / 'SEAL.json').items() if name != 'at'
              for path, sha in section['files'].items()}
    inputs = read(case / 'inputs/SOURCES.json')['sources']
    indexed_names = {source.get('file') for source in inputs}
    urls, retained = {}, set()
    for source in inputs:
        if source.get('retained') and source.get('file'):
            path = str(case / 'inputs' / source['file'])
            sealed.setdefault(path, source['sha256'])
            urls[source['sha256']] = source.get('url')
            retained.add(path)
    work = read(directory / 'research.json')['research']
    findings = []
    def collect(dimension, finding, pins, locator, owner):
        for pin in pins:
            path = (owner / pin['path']).resolve()
            sha = pin['sha256']
            if sealed.get(str(path)) != sha:
                raise ValueError(f'source is not a sealed receipt: {path}')
            parts = path.relative_to(case).parts
            owned_copy = (path.parent == case / 'inputs' and path.name not in indexed_names
                          and sealed.get(str(owner / 'evidence' / path.name)) == sha)
            if (str(path) in retained or owned_copy
                    or (len(parts) > 2 and parts[1] in ('evidence', 'checks'))
                    or (len(parts) > 2 and parts[:2] == ('inputs', 'forensics'))):
                locations = source_locators(locator)
                specific = [item for item in locations if item.startswith(path.name + ':')]
                findings.append((dimension, finding, ' · '.join(specific or locations) or path.name, urls.get(sha), path, sha))
    for dim, entry in work.items():
        start = len(findings)
        collect(dim, entry['finding'], entry['evidence'], entry.get('source_locator'), directory)
        if len(findings) == start:
            raise ValueError(f'{dim} finding needs a sealed primary source')
        for route in entry.get('routes', []):
            if route.get('evidence'):
                collect(dim, route['observation'], route['evidence'], route.get('source_locator'), directory)
    review = read(case / 'reviewer/review.json')
    collect('review', review['basis'], review['evidence'], review.get('source_locator'), case / 'reviewer')
    packed = radar_dossier.pack(record, findings)
    if set(CAUSAL_DIMENSIONS) <= set(work) and not (set(RESEARCH_FIELDS) - {'residual'} <= set(work)):
        packed['attribution_first'] = True
    return packed


def land_record(case: Path, info: dict, record: dict, items: list[dict], status: str, bundle: dict) -> dict:
    base, cid = info['base']['revision'], info['class_id']
    patch_path = case / 'land' / 'patch.jsonl'
    current = ledger(case, 'get', cid)
    if not patch_path.exists():
        if current['revision'] != base:
            return set_state(case, 'HOLD', stage='land', next='the canonical row changed since prepare; reconcile first')
        row = copy.deepcopy(current['row'])
        row.update(status=status, causal_research=record)
        if status in AI_STATUSES:
            if ledger(case, 'check').get('jsonl_byte_identical') is not True:
                return set_state(case, 'HOLD', stage='land', next='the local export differs from Neon; export it first')
            duplicates = duplicate_tps(row)
            if duplicates:
                return set_state(case, 'HOLD', stage='land', next=f'duplicate TP aliases with {duplicates}; fold first')
        else:
            row.update(site_scope=None, site_tier=None)
        ledger_store.validate_update(current['row'], row)
        patch_path.write_text(json.dumps({'expected_revision': base, 'row': row,
                                          'assessment_ids': [i['assessment_id'] for i in items],
                                          'source_bundle': bundle},
                                         ensure_ascii=False, sort_keys=True) + '\n')
    patch = read(patch_path)
    if ('source_bundle' not in patch and current['revision'] == base
            and not (case / 'land/finalize-intent.json').exists()):
        patch['source_bundle'] = bundle
        write(patch_path, patch)
    committed = current['revision'] == base + 1 and current['row'] == patch['row']
    if not committed and current['revision'] != base:
        return set_state(case, 'HOLD', stage='land', next='unexpected canonical revision; inspect history before any write')
    started = store_assessments(case, info, items)
    if not committed:
        intent = case / 'land' / 'finalize-intent.json'
        if intent.exists():
            return set_state(case, 'HOLD', stage='land',
                             next='a previous finalize has no matching landing; inspect history before any new write')
        write(intent, {'at': now(), 'patch_sha256': digest(patch_path)})
        description = ("primary report, independent blind facts and source review" if direct_review(case)
                       else "independent full audits, adjudication and review")
        ledger(case, 'finalize', str(patch_path), '--actor', info['leader'], '--description',
               f"{info['run']} case {info['key']}: {description}",
               structured=False)
    row, history = ledger(case, 'get', cid), ledger(case, 'history', cid)
    latest = history['versions'][-1]
    if (row['revision'] != base + 1 or row['row'] != patch['row'] or latest['revision'] != row['revision']
            or latest['row'] != row['row'] or latest['actor'] != info['leader']
            or sorted(latest['source_assessment_ids']) != sorted(set(patch['assessment_ids']))
            or latest['checksum'] != ledger_store.sha256(ledger_store.raw_row(patch['row']))):
        raise ValueError('readback differs from the prepared patch')
    if ledger(case, 'check').get('jsonl_byte_identical') is not True:
        ledger(case, 'export', structured=False)
        if ledger(case, 'check').get('jsonl_byte_identical') is not True:
            raise ValueError('export is not byte-identical to Neon')
    complete_runs(case, started)
    release_claim(info)
    return set_state(case, 'LANDED', status=status, verdict=record['verdict'], revision=row['revision'],
                     change_set_id=row['change_set_id'],
                     publication='PENDING' if status in AI_STATUSES else 'NOT_PUBLIC')


def land(run: str, only: set[str] | None = None) -> list[dict]:
    results = []
    for case in cases(run):
        if only and case.name not in only:
            continue
        try:
            with (case / '.prompt.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                results.append(land_case(case))
        except (OSError, ValueError, KeyError, TypeError, claims.ClaimsError) as exc:
            results.append(set_state(case, 'HOLD', stage='land', next=f'landing: {exc}'))
    return results


def stop(run: str, key: str, reason: str, evidence: Path | None = None) -> dict:
    case = case_dir(run, key)
    detail = {'at': now(), 'case': key, 'reason': reason}
    if evidence:
        detail['evidence'] = {'path': str(evidence.resolve()), 'sha256': digest(evidence)}
    write(run_dir(run) / 'STOP', detail)
    return set_state(case, 'STOPPED', reason=reason,
                     next='Tell the user; do not resume, rephrase or switch models until they resolve it.')


def short(value, limit: int = 240):
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + '...'
    if isinstance(value, dict):
        return {key: short(item, limit) for key, item in value.items()}
    if isinstance(value, list):
        return [short(item, limit) for item in value]
    return value


def compare(run: str, key: str) -> dict:
    case = case_dir(run, key)
    info = read(case / 'case.json')
    if info.get('focused') and not (case / 'auditor2/record.json').exists():
        if not (case / 'blind.json').exists():
            raise ValueError('seal the independent blind answer before comparing')
        facts = verify_blind(case, info)
        primary = case / 'auditor1'
        record = read(primary / 'record.json')
        compared = radar_focus.route(case, info, record, read(primary / 'research.json')['research'], facts)
        if (case / 'route.json').exists():
            routed = read(case / 'route.json')
            compared.update(path=routed['path'], reasons=routed['reasons'])
        return {'case': key, 'class_id': info['class_id'], 'primary': record['verdict'], 'blind': facts['verdict'],
                **compared}
    names = [*lanes_of(info), 'adjudicator']
    records = {name: read(case / name / 'record.json') for name in names if (case / name / 'record.json').is_file()}
    if len(records) < 2:
        raise ValueError('compare needs at least two delivered records')
    return {'case': key, 'class_id': info['class_id'],
            'records': {name: {'model': info['roles'].get(name, {}).get('model', 'unrecorded'),
                               'verdict': record.get('verdict')} for name, record in records.items()},
            'differences': short(research_differences_many(records))}


def case_status(directory: Path) -> dict:
    info = read(directory / 'case.json')
    state = {'case': directory.name, 'class_id': info['class_id'], **state_of(directory)}
    phase = state['phase']
    steps = {'PREPARED': (['auditor1', 'factcheck'] if info.get('focused') else lanes_of(info), 'seal'),
             'EXPANDED': (['auditor2'], 'seal'), 'SEALED': (['adjudicator'], 'check'),
             'CHECKED': (['reviewer'], 'land')}
    if phase not in steps:
        return state
    if (directory.parent / 'STOP').exists():
        return {**state, 'run_stopped': True, 'next': 'Consult the recorded batch stop.'}
    if state.get('reopened'):
        return state  # The adjudicator's directory still contains the returned draft.
    roles, command = steps[phase]
    # A returned review retains the previous assignments in its audit history.
    assigned = {role for role in roles if role in info.get('roles', {})
                and info['roles'][role].get('at', '') >= state.get('at', '')}
    if not assigned:
        return state
    unassigned = [role for role in roles if role not in assigned]
    if unassigned:
        state['next'] = 'Prompt ' + ', '.join(unassigned) + '.'
    else:
        files = {'factcheck': ('facts.json',), 'adjudicator': (*LANE_FILES, 'decision.json'),
                 'reviewer': ('review.json',)}
        pending = [role for role in roles
                   if not all((directory / role / name).is_file() for name in files.get(role, LANE_FILES))]
        state['next'] = ('Check the existing assignments for ' + ', '.join(pending) + '.'
                         if pending else f'Run {command} to validate the submitted files.')
    return state


def status(run: str) -> list[dict]:
    return [case_status(directory) for directory in cases(run)]


def main() -> int:
    parser = argparse.ArgumentParser(description='Prepare, seal, check and land radar cases researched by host-agent subagents')
    sub = parser.add_subparsers(dest='action', required=True)
    p = sub.add_parser('prepare')
    p.add_argument('--run', required=True)
    p.add_argument('--manifest', type=Path, required=True)
    p.add_argument('--leader', required=True)
    p.add_argument('--cutoff', default=now())
    p.add_argument('--no-fetch', action='store_true')
    p.add_argument('--auditors', type=int, help='use the full independent-report workflow with N auditors')
    p.add_argument('--single-draft', action='store_true')
    p = sub.add_parser('render')
    p.add_argument('directory', type=Path)
    p = sub.add_parser('prompt')
    p.add_argument('--run', required=True)
    p.add_argument('--case', required=True)
    p.add_argument('--role', required=True)
    p.add_argument('--model', required=True)
    p.add_argument('--host')
    p = sub.add_parser('receive')
    p.add_argument('--run', required=True)
    p.add_argument('--case', required=True)
    p.add_argument('--role', required=True)
    p.add_argument('--reply', required=True, type=Path)
    p.add_argument('--assignment-sha256', required=True)
    p = sub.add_parser('lint')
    p.add_argument('directory', type=Path)
    for name in ('seal', 'check', 'reopen', 'compare'):
        p = sub.add_parser(name)
        p.add_argument('--run', required=True)
        p.add_argument('--case', required=True)
        if name == 'check':
            p.add_argument('--dry-run', action='store_true')
    p = sub.add_parser('land')
    p.add_argument('--run', required=True)
    p.add_argument('--case', action='append')
    p = sub.add_parser('status')
    p.add_argument('--run', required=True)
    p = sub.add_parser('dossier', help='build a deterministic pre-analysis evidence dossier for a prepared case')
    p.add_argument('--run', required=True)
    p.add_argument('--case', required=True)
    p.add_argument('--repo', type=Path)
    p = sub.add_parser('forensic-pack', help='materialize neutral SHA-256-pinned git receipts under inputs/forensics/ to slash role token spend')
    p.add_argument('--run', required=True)
    p.add_argument('--case', required=True)
    p.add_argument('--repo', type=Path)
    p = sub.add_parser('analyze', help='run end-to-end deterministic new-case analysis with contract synthesis and self-verification')
    p.add_argument('--run', required=True)
    p.add_argument('--case', required=True)
    p.add_argument('--repo', type=Path)
    p.add_argument('--intro')
    p.add_argument('--fix')
    p = sub.add_parser('resolve-gaps', help='read-only audit and classification of all EVIDENCE_GAP/BLOCKED ledger cases')
    p.add_argument('--full', action='store_true')
    p = sub.add_parser('credit-plan', help='compute real-ledger AI credit budget and reduction projection')
    p.add_argument('--no-verify-positives', action='store_true')
    p = sub.add_parser('stop')
    p.add_argument('--run', required=True)
    p.add_argument('--case', required=True)
    p.add_argument('--reason', required=True)
    p.add_argument('--evidence', type=Path)
    args = parser.parse_args()
    try:
        if args.action == 'prepare':
            result = prepare(args.run, args.manifest, args.leader, args.cutoff, fetch=not args.no_fetch,
                             auditors=args.auditors, single_draft=args.single_draft)
        elif args.action == 'prompt':
            print(prompt(args.run, args.case, args.role, args.model, args.host))
            return 0
        elif args.action in ('render', 'seal', 'check', 'reopen'):
            case = args.directory.resolve().parent if args.action == 'render' else case_dir(args.run, args.case)
            role_check = args.action == 'render' or (args.action == 'check' and args.dry_run)
            with (case / '.prompt.lock').open('r' if role_check else 'a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if args.action == 'render':
                    directory = args.directory.resolve()
                    result = radar_submission.render(directory, case / 'scratch' / directory.name / 'submission.json')
                elif args.action == 'seal':
                    result = seal(args.run, args.case)
                elif args.action == 'check':
                    result = check(args.run, args.case, args.dry_run)
                else:
                    result = reopen(args.run, args.case)
        elif args.action == 'receive':
            case = case_dir(args.run, args.case)
            with (case / '.prompt.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                result = receive_document(case, args.role, args.reply, args.assignment_sha256)
        elif args.action == 'lint':
            directory = args.directory.resolve()
            problems = lint(directory, read(directory.parent / 'case.json')['class_id'])
            result = {'directory': str(directory), 'problems': problems}
        elif args.action == 'compare':
            result = compare(args.run, args.case)
        elif args.action == 'land':
            result = land(args.run, set(args.case or []))
        elif args.action == 'dossier':
            import radar_fast_analyze
            result = radar_fast_analyze.build_case_dossier(case_dir(args.run, args.case), repo_path=args.repo)
        elif args.action == 'forensic-pack':
            import radar_credit_optimizer
            result = radar_credit_optimizer.build_neutral_forensic_pack(case_dir(args.run, args.case), repo_path=args.repo)
        elif args.action == 'analyze':
            import radar_fast_analyze
            result = radar_fast_analyze.analyze_new_case(
                case_dir(args.run, args.case), repo_path=args.repo, intro_hint=args.intro, fix_hint=args.fix
            )
        elif args.action == 'resolve-gaps':
            import evidence_gap_resolver
            rep = evidence_gap_resolver.classify_all_ledger_gaps(ledger_store.DEFAULT_LEDGER)
            result = rep if args.full else {k: v for k, v in rep.items() if k != 'items'}
        elif args.action == 'credit-plan':
            import radar_credit_optimizer
            result = radar_credit_optimizer.plan_ledger_credit_budget(
                ledger_store.DEFAULT_LEDGER, verify_positives_with_llm=not args.no_verify_positives
            )
        elif args.action == 'stop':
            result = stop(args.run, args.case, args.reason, args.evidence)
        else:
            result = status(args.run)
    except (OSError, ValueError, KeyError, TypeError, claims.ClaimsError) as exc:
        parser.error(str(exc))
    for item in result if isinstance(result, list) else [result]:
        print(json.dumps(item, sort_keys=True, ensure_ascii=False))
    return 1 if isinstance(result, dict) and result.get('problems') else 0


if __name__ == '__main__':
    raise SystemExit(main())
