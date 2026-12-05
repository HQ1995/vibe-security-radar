import copy
import json
import os
from pathlib import Path
import sys

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import claims
import ledger_store
import radar_case
from audit_reduction_gate import WORK_DIMENSIONS, digest
from compare_slots import RESEARCH_FIELDS
from test_audit_record_gates import GOOD, IMPACT, REFUTED

IDS = {'alias-a': 'GHSA-1234-5678-90ab', 'alias-b': 'GHSA-2345-6789-cdef'}


class FakeLedger:
    def __init__(self, rows):
        self.rows = {cid: {'revision': 1, 'change_set_id': 'initial', 'row': row} for cid, row in rows.items()}
        self.assessments, self.runs, self.sources, self.actors, self.calls = {}, {}, {}, {}, []
        self.interrupt = False

    def __call__(self, root, *args, structured=True):
        command = args[0]
        self.calls.append(command)
        if command == 'get':
            return copy.deepcopy(self.rows[args[1]])
        if command == 'history':
            cid, current = args[1], self.rows[args[1]]
            return {'class_id': cid,
                    'assessments': [{k: copy.deepcopy(v) for k, v in item.items() if k != 'class_id'}
                                    for item in self.assessments.values() if item['class_id'] == cid],
                    'versions': [{**copy.deepcopy(current), 'actor': self.actors.get(cid, 'importer'),
                                  'checksum': ledger_store.sha256(ledger_store.raw_row(current['row'])),
                                  'source_assessment_ids': self.sources.get(cid, [])}]}
        if command == 'run-start':
            run_id = args[args.index('--run-id') + 1]
            assert run_id not in self.runs, 'a scan run must never start twice'
            self.runs[run_id] = 'active'
            return {'run_id': run_id}
        if command == 'run-complete':
            assert self.runs[args[1]] == 'active'
            self.runs[args[1]] = 'complete'
            return 'completed'
        if command == 'assessment-add':
            for line in Path(args[1]).read_text().splitlines():
                item = json.loads(line)
                assert self.runs.get(item['run_id']) == 'active'
                self.assessments.setdefault(item['assessment_id'], item)
            return {'inserted': list(self.assessments), 'skipped': []}
        if command == 'finalize':
            actor = args[args.index('--actor') + 1]
            patch = json.loads(Path(args[1]).read_text())
            cid = patch['row']['class_id']
            assert self.rows[cid]['revision'] == patch['expected_revision']
            self.rows[cid] = {'revision': patch['expected_revision'] + 1, 'change_set_id': 'committed',
                              'row': copy.deepcopy(patch['row'])}
            self.sources[cid], self.actors[cid] = sorted(set(patch['assessment_ids'])), actor
            if self.interrupt:
                raise ValueError('simulated interruption after commit')
            return 'applied'
        if command in ('check', 'export'):
            return {'jsonl_byte_identical': True, 'sha256': 'f' * 64}
        raise AssertionError(args)


@pytest.fixture
def env(tmp_path, monkeypatch):
    import radar_pass
    site = tmp_path / 'public.json'
    radar_case.write(site, {'snapshot': {'generated_at': '2026-11-29', 'ledger_reviewed': 0}, 'cases': []})
    monkeypatch.setattr(radar_pass, 'PUBLIC_DATA', site)
    monkeypatch.setattr(radar_case, 'RESEARCH', tmp_path / 'research')
    monkeypatch.setattr(claims, 'DEFAULT_CLAIMS', tmp_path / 'claims.jsonl')
    fake = FakeLedger({cid: {'class_id': cid, 'status': 'UNANALYZED', 'advisory_ids': [aid], 'repo': 'example/project'}
                       for cid, aid in IDS.items()})
    monkeypatch.setattr(radar_case, 'ledger', fake)
    models = tmp_path / 'models.json'
    models.write_text(json.dumps({'auditor': ['model-a', 'model-b', 'model-c'], 'adjudicator': ['model-strong'],
                                  'reviewer': ['model-strong']}))
    monkeypatch.setattr(radar_case, 'MODELS', models)

    def prepare(*cids, auditors=2):
        (tmp_path / 'manifest.txt').write_text(''.join(c + '\n' for c in cids))
        return radar_case.prepare('pilot', tmp_path / 'manifest.txt', 'leader', '2026-10-14T00:00:00Z',
                                  fetch=False, auditors=auditors)
    return fake, prepare


def record(cid, **changes):
    aid = IDS[cid]
    return {**REFUTED, 'class_id': cid, 'advisory_ids': [aid], 'advisory_aliases': [{'id': aid, 'state': 'ACTIVE'}],
            'case_summary': 'The fixture claim was refuted; AI attribution is inapplicable.',
            'protocol_version': radar_case.CONTRACT_VERSION, **changes}


def blocked(cid):
    aid = IDS[cid]
    return {**GOOD, 'class_id': cid, 'advisory_ids': [aid], 'advisory_aliases': [{'id': aid, 'state': 'ACTIVE'}],
            'case_summary': 'The decisive attribution evidence is unavailable.', 'verdict': 'EVIDENCE_GAP', 'protocol_version': radar_case.CONTRACT_VERSION, 'impact': IMPACT,
            'ai_marker': {'state': 'UNKNOWN'},
            'evidence': 'The repair commit is referenced by the advisory but is not in any public repository.',
            'remaining_gap': 'the fix object is not public', 'flip_condition': 'the fix object is published'}


def deliver(directory, value):
    (directory / 'evidence').mkdir(exist_ok=True)
    source = directory / 'evidence' / 'source.txt'
    source.write_text('Harmless fixture observation.\n')
    receipt = {'path': 'evidence/source.txt', 'sha256': digest(source)}
    work = {d: {'evidence_grade': 'BOUND', 'work_state': 'COMPLETE', 'finding': 'Fixture finding.', 'source_locator': 'fixture observation',
                'missing_fact': None, 'next_permitted_route': None, 'routes': [], 'evidence': [receipt]}
            for d in WORK_DIMENSIONS}
    (directory / 'REPORT.md').write_text('Fixture report.\n')
    (directory / 'record.json').write_text(json.dumps(value))
    (directory / 'research.json').write_text(json.dumps({'research': work}))
    (directory / 'SUMMARY.md').write_text('Fixture summary.\n')
    return receipt


def audited(key, value):
    case = radar_case.case_dir('pilot', key)
    lanes = radar_case.lanes_of(json.loads((case / 'case.json').read_text()))
    for lane, model in zip(lanes, ('model-a', 'model-b', 'model-c')):
        radar_case.prompt('pilot', key, lane, model=model, host='test')
        deliver(case / lane, value)
    return case


def adjudicate(case, value, **decision):
    receipt = deliver(case / 'adjudicator', value)
    body = {'status': 'ACCEPTED', 'basis': 'Fixture basis.', 'reviewed_dimensions': list(RESEARCH_FIELDS),
            'resolutions': {}, 'evidence': [receipt], **decision}
    (case / 'adjudicator' / 'decision.json').write_text(json.dumps(body))


def review(case, decision='ACCEPT', follow_ups=None):
    cited = case / 'adjudicator' / 'evidence' / 'source.txt'
    (case / 'reviewer' / 'review.json').write_text(json.dumps({
        'decision': decision, 'basis': 'Fixture review.',
        'evidence': [{'path': str(cited), 'sha256': digest(cited)}],
        **({'follow_ups': follow_ups} if follow_ups is not None else {}),
        'next_question': 'Fixture question.' if decision == 'RETURN' else None}))


def checked(key, value):
    case = audited(key, value)
    assert radar_case.seal('pilot', key)['phase'] == 'SEALED'
    radar_case.prompt('pilot', key, 'adjudicator', 'model-strong')
    adjudicate(case, value)
    assert radar_case.check('pilot', key)['phase'] == 'CHECKED'
    radar_case.prompt('pilot', key, 'reviewer', 'model-strong')
    return case


def occupied(cid):
    return claims.occupancy(claims.state(claims.load(claims.DEFAULT_CLAIMS)), cid)['claimed']


def test_case_runs_from_prepare_to_a_verified_landing(env):
    fake, prepare = env
    assert [r['phase'] for r in prepare('alias-a')] == ['PREPARED']
    assert occupied('alias-a')
    case = audited('001', record('alias-a'))
    assert radar_case.seal('pilot', '001')['phase'] == 'SEALED'
    assert not os.access(case / 'auditor1' / 'record.json', os.W_OK)
    assert str(case / 'auditor2') in radar_case.prompt('pilot', '001', 'adjudicator', 'model-strong')
    adjudicate(case, record('alias-a'))
    assert radar_case.check('pilot', '001', dry_run=True) == {'case': '001', 'ready': True,
                                                               'outcome': 'ACCEPTED', 'problems': []}
    assert radar_case.check('pilot', '001')['phase'] == 'CHECKED'
    assert 'review.json' in radar_case.prompt('pilot', '001', 'reviewer', 'model-strong')
    review(case)
    assert radar_case.land('pilot')[0]['phase'] == 'LANDED'
    landed = fake.rows['alias-a']
    assert landed['revision'] == 2 and landed['row']['status'] == 'FALSE_POSITIVE'
    assert landed['row']['causal_research'] == record('alias-a')
    assert len(fake.assessments) == 4 and set(fake.runs.values()) == {'complete'}
    assert sorted(a['verdict'] for a in fake.assessments.values()) == ['FALSE_POSITIVE'] * 3 + ['REVIEW_ACCEPT']
    models = {a['metadata']['role']: a['metadata']['model'] for a in fake.assessments.values()}
    assert models == {'auditor1': 'model-a', 'auditor2': 'model-b', 'adjudicator': 'model-strong', 'reviewer': 'model-strong'}
    assert not occupied('alias-a')
    assert radar_case.land('pilot')[0]['phase'] == 'LANDED'
    assert fake.calls.count('finalize') == 1


def test_seal_waits_for_both_lanes(env):
    _, prepare = env
    prepare('alias-a')
    case = radar_case.case_dir('pilot', '001')
    radar_case.prompt('pilot', '001', 'auditor1', 'model-a')
    deliver(case / 'auditor1', record('alias-a'))
    state = radar_case.seal('pilot', '001')
    assert state['phase'] == 'HOLD' and 'auditor2: missing REPORT.md' in state['problems']
    assert not (case / 'SEAL.json').exists() and os.access(case / 'auditor1' / 'record.json', os.W_OK)
    with pytest.raises(ValueError):
        radar_case.prompt('pilot', '001', 'adjudicator', 'model-strong')


def test_a_changed_sealed_lane_stops_adjudication(env):
    _, prepare = env
    prepare('alias-a')
    case = audited('001', record('alias-a'))
    radar_case.seal('pilot', '001')
    radar_case.prompt('pilot', '001', 'adjudicator', 'model-strong')
    (case / 'auditor2' / 'late-note.md').write_text('added after sealing\n')
    adjudicate(case, record('alias-a'))
    state = radar_case.check('pilot', '001')
    assert state['phase'] == 'HOLD' and any('late-note.md' in p for p in state['problems'])


def test_gate_problems_go_back_to_the_adjudicator(env):
    _, prepare = env
    prepare('alias-a')
    case = audited('001', record('alias-a'))
    radar_case.seal('pilot', '001')
    radar_case.prompt('pilot', '001', 'adjudicator', 'model-strong')
    adjudicate(case, record('alias-a'), basis='')
    dry = radar_case.check('pilot', '001', dry_run=True)
    assert not dry['ready'] and any('basis' in p for p in dry['problems'])
    assert not (case / '.decisions-dry-run.json').exists()
    assert radar_case.check('pilot', '001')['phase'] == 'HOLD'
    assert os.access(case / 'adjudicator' / 'record.json', os.W_OK)
    adjudicate(case, record('alias-a'))
    assert radar_case.check('pilot', '001')['phase'] == 'CHECKED'


def test_accepted_follow_ups_land_in_remaining_gap(env):
    fake, prepare = env
    prepare('alias-a')
    case = checked('001', record('alias-a'))
    review(case, follow_ups=['Name the merge that carries the repair onto the release branch.'])
    assert radar_case.land('pilot')[0]['phase'] == 'LANDED'
    landed = fake.rows['alias-a']['row']['causal_research']
    assert 'Review follow-ups' in landed['remaining_gap']
    assert landed['remaining_gap'].endswith('Name the merge that carries the repair onto the release branch.')
    assert {k: v for k, v in landed.items() if k != 'remaining_gap'} == {
        k: v for k, v in record('alias-a').items() if k != 'remaining_gap'}


def test_follow_ups_must_be_sentences(env):
    fake, prepare = env
    prepare('alias-a')
    case = checked('001', record('alias-a'))
    review(case, follow_ups=['ok', ''])
    with pytest.raises(ValueError, match='follow_ups'):
        radar_case.review_of(case)


def test_a_returned_review_is_reopened_without_losing_the_original(env):
    fake, prepare = env
    prepare('alias-a')
    case = checked('001', record('alias-a'))
    with pytest.raises(ValueError, match='returned'):
        radar_case.reopen('pilot', '001')
    review(case, 'RETURN')
    state = radar_case.land('pilot')[0]
    assert state['phase'] == 'RETURNED' and state['next_question'] == 'Fixture question.'
    assert 'finalize' not in fake.calls and occupied('alias-a')
    assert radar_case.reopen('pilot', '001')['phase'] == 'SEALED'
    assert (case / 'adjudicator-v1' / 'decision.json').is_file() and (case / 'reviewer-v1' / 'review.json').is_file()
    assert os.access(case / 'adjudicator' / 'record.json', os.W_OK)
    assert radar_case.check('pilot', '001')['phase'] == 'CHECKED'
    review(case)
    assert radar_case.land('pilot')[0]['phase'] == 'LANDED'


def test_a_review_may_cite_the_case_inputs_but_not_unsealed_files(env):
    fake, prepare = env
    prepare('alias-a')
    case = checked('001', record('alias-a'))
    advisory = next(p for p in (case / 'inputs').rglob('*') if p.is_file())
    stray = case / 'scratch' / 'reviewer' / 'note.txt'
    stray.write_text('scratch\n')
    receipt = case / 'reviewer' / 'evidence' / 'recheck.json'
    receipt.parent.mkdir()
    receipt.write_text('{}\n')
    for cited, ok in ((advisory, True), (receipt, True), (stray, False)):
        (case / 'reviewer' / 'review.json').write_text(json.dumps({
            'decision': 'RETURN', 'basis': 'Fixture review.', 'next_question': 'Fixture question.',
            'evidence': [{'path': str(cited), 'sha256': digest(cited)}]}))
        if ok:
            assert radar_case.review_of(case)['decision'] == 'RETURN'
        else:
            with pytest.raises(ValueError, match='pinned to sealed files'):
                radar_case.review_of(case)


def test_accept_requires_a_pinned_source_beyond_the_lane_conclusion(env):
    _, prepare = env
    prepare('alias-a')
    case = checked('001', record('alias-a'))
    path = case / 'reviewer' / 'review.json'
    cited = case / 'adjudicator' / 'REPORT.md'
    for evidence, error in (({'path': str(cited), 'sha256': digest(cited)}, 'source evidence'),
                            ({'path': str(case / 'absent'), 'sha256': None}, 'pinned')):
        path.write_text(json.dumps({'decision': 'ACCEPT', 'basis': 'Fixture.', 'evidence': [evidence]}))
        with pytest.raises(ValueError, match=error):
            radar_case.review_of(case)


def test_a_researched_blocker_lands_as_blocked(env):
    import radar_pass
    fake, prepare = env
    prepare('alias-a')
    case = audited('001', blocked('alias-a'))
    radar_case.seal('pilot', '001')
    radar_case.prompt('pilot', '001', 'adjudicator', 'model-strong')
    adjudicate(case, blocked('alias-a'), status='BLOCKED', next_question='Is the fix object published?')
    assert not radar_case.check('pilot', '001', dry_run=True)['ready']
    sidecar = case / 'adjudicator/research.json'
    work = radar_case.read(sidecar)
    question = 'Is the fix object published?'
    fix = work['research']['fix']
    fix.update(evidence_grade='UNRESOLVED', missing_fact=question, routes=[{
        'id': 'release', 'question': question, 'source': 'Maintainer release', 'evidence_type': 'announcement',
        'status': 'UNAVAILABLE', 'observation': 'The maintainer confirms that the object is private.', 'evidence': fix['evidence']}])
    radar_case.write(sidecar, work)
    assert not radar_case.check('pilot', '001', dry_run=True)['ready']
    # In this fixture the missing fix is the only source identifying the causal author.
    work['research']['ai'] = {**fix, 'missing_fact': 'Who wrote the causal change identified by this repair?'}
    radar_case.write(sidecar, work)
    assert radar_case.check('pilot', '001', dry_run=True)['outcome'] == 'BLOCKED'
    assert radar_case.check('pilot', '001')['research'] == 'BLOCKED'
    review(case)
    state = radar_case.land('pilot')[0]
    assert state['phase'] == 'LANDED' and state['status'] == 'BLOCKED'
    landed = fake.rows['alias-a']
    assert landed['revision'] == 2 and landed['row']['status'] == 'BLOCKED'
    assert landed['row']['causal_research']['verdict'] == 'EVIDENCE_GAP' and 'remaining_gap' not in landed['row']
    assert len(fake.assessments) == 4 and not occupied('alias-a')
    assert radar_pass.review_state(case, radar_case.read(case / 'case.json'), state, landed['row']) == 'VERIFIED_BLOCKED'
    gate = radar_case.read(case / 'gate.json')
    gate['research_work']['worklist'] = [{'dimension': 'ai', 'next_permitted_route': 'author'}]
    assert radar_case.outcome(gate, 'alias-a', require_frontier=True) is None


def test_an_occupied_case_is_not_researched(env):
    _, prepare = env
    claims.claim(claims.DEFAULT_CLAIMS, 'alias-a', 'someone', scope='other')
    assert prepare('alias-a')[0]['phase'] == 'FOREIGN_HOLD'
    with pytest.raises(ValueError):
        radar_case.prompt('pilot', '001', 'auditor1', 'model-a')


def test_a_stop_blocks_new_work_in_the_run(env):
    _, prepare = env
    prepare('alias-a', 'alias-b')
    assert radar_case.stop('pilot', '001', 'upstream safety refusal')['phase'] == 'STOPPED'
    with pytest.raises(ValueError):
        radar_case.prompt('pilot', '002', 'auditor1', 'model-a')
    with pytest.raises(ValueError):
        prepare('alias-a')


def test_an_interrupted_finalize_is_recovered_by_readback_never_replayed(env):
    fake, prepare = env
    prepare('alias-a', 'alias-b')
    for key, cid in (('001', 'alias-a'), ('002', 'alias-b')):
        review(checked(key, record(cid)))
    fake.interrupt = True
    assert radar_case.land('pilot', {'001'})[0]['phase'] == 'HOLD'
    fake.interrupt = False
    assert radar_case.land('pilot', {'001'})[0]['phase'] == 'LANDED'
    assert fake.calls.count('finalize') == 1
    case = radar_case.case_dir('pilot', '002')
    (case / 'land').mkdir(exist_ok=True)
    (case / 'land' / 'finalize-intent.json').write_text('{}')
    state = radar_case.land('pilot', {'002'})[0]
    assert state['phase'] == 'HOLD' and 'previous finalize' in state['next']
    assert fake.calls.count('finalize') == 1


def test_more_models_give_more_independent_lanes(env):
    fake, prepare = env
    with pytest.raises(ValueError):
        prepare('alias-a', auditors=1)
    with pytest.raises(ValueError):
        prepare('alias-a', auditors=4)
    prepare('alias-a', auditors=3)
    case = radar_case.case_dir('pilot', '001')
    assert 'one of 3 independent auditors' in radar_case.prompt('pilot', '001', 'auditor3', model='model-c')
    for lane, model in (('auditor1', 'model-a'), ('auditor2', 'model-b')):
        radar_case.prompt('pilot', '001', lane, model=model)
    for lane in ('auditor1', 'auditor2'):
        deliver(case / lane, record('alias-a'))
    deliver(case / 'auditor3', record('alias-a', false_positive_ground='ADVISORY_MISATTRIBUTED'))
    seen = radar_case.compare('pilot', '001')
    assert seen['records']['auditor3'] == {'model': 'model-c', 'verdict': 'FALSE_POSITIVE'}
    assert seen['differences']['advisory']['false_positive_ground'] == {
        'auditor1': 'MECHANISM_REFUTED', 'auditor2': 'MECHANISM_REFUTED', 'auditor3': 'ADVISORY_MISATTRIBUTED'}
    deliver(case / 'auditor3', record('alias-a'))
    radar_case.seal('pilot', '001')
    assert 'auditor3' in radar_case.prompt('pilot', '001', 'adjudicator', 'model-strong')
    adjudicate(case, record('alias-a'))
    assert radar_case.check('pilot', '001')['phase'] == 'CHECKED'
    assert json.loads((case / 'decisions.json').read_text())['reduction']['auditors'] == ['auditor1', 'auditor2', 'auditor3']
    radar_case.prompt('pilot', '001', 'reviewer', 'model-strong')
    review(case)
    assert radar_case.land('pilot')[0]['phase'] == 'LANDED'
    assert len(fake.assessments) == 5


def test_simultaneous_prompts_keep_both_assignments(env):
    _, prepare = env
    prepare('alias-a')
    both = Barrier(2)

    def assign(role, model):
        both.wait(timeout=5)
        return radar_case.prompt('pilot', '001', role, model)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(assign, 'auditor1', 'model-a'), pool.submit(assign, 'auditor2', 'model-b')]
        assert all(f.result() for f in futures)
    info = radar_case.read(radar_case.case_dir('pilot', '001') / 'case.json')
    assert {k: v['model'] for k, v in info['roles'].items()} == {'auditor1': 'model-a', 'auditor2': 'model-b'}


def test_only_preferred_models_and_one_model_per_auditor(env):
    _, prepare = env
    prepare('alias-a')
    with pytest.raises(ValueError, match='models.json'):
        radar_case.prompt('pilot', '001', 'auditor1', 'some-other-model')
    with pytest.raises(ValueError, match='models.json'):
        radar_case.prompt('pilot', '001', 'auditor1', 'model-strong')
    radar_case.prompt('pilot', '001', 'auditor1', 'model-a')
    with pytest.raises(ValueError, match="unused: \\['model-b', 'model-c'\\]"):
        radar_case.prompt('pilot', '001', 'auditor2', 'model-a')
    radar_case.prompt('pilot', '001', 'auditor1', 'model-c')
    radar_case.prompt('pilot', '001', 'auditor2', 'model-a')


def test_a_folded_duplicate_does_not_hold_landing(tmp_path, monkeypatch):
    export = tmp_path / 'ledger.jsonl'
    rows = [{'class_id': 'alias-a', 'status': 'AI_CODE_FLAWED', 'advisory_ids': ['GHSA-1234-5678-90ab', 'CVE-2026-1']},
            {'class_id': 'alias-b', 'status': 'AI_ROOT_CAUSE', 'advisory_ids': ['CVE-2026-1'], 'duplicate_of_class_id': 'alias-a'},
            {'class_id': 'alias-c', 'status': 'AI_ROOT_CAUSE', 'advisory_ids': ['GHSA-1234-5678-90AB']}]
    export.write_text(''.join(json.dumps(r) + '\n' for r in rows))
    monkeypatch.setattr(ledger_store, 'DEFAULT_LEDGER', export)
    assert radar_case.duplicate_tps(rows[0]) == ['alias-c']


def test_single_draft_pass_keeps_existing_review_and_seal(env, tmp_path):
    import radar_pass
    fake, _ = env
    snapshot = tmp_path / "ledger.jsonl"
    def export():
        snapshot.write_text("".join(json.dumps(v["row"]) + "\n" for v in fake.rows.values()))
    export()
    out = tmp_path / "draft"
    cutoff = "2026-10-14T00:00:00Z"
    radar_pass.freeze(out, snapshot, cutoff, 1)
    assert radar_pass.progress(out, snapshot)["by_state"] == {"UNSTARTED": 2}
    manifest = tmp_path / "manifest.txt"
    manifest.write_text("alias-a\n")
    radar_case.prepare("draft-0001", manifest, "leader", "2026-10-14T00:00:00Z",
                       fetch=False, auditors=2, single_draft=True)
    case = radar_case.case_dir("draft-0001", "001")

    def isolated_cli(role, *args):
        import subprocess
        from tempfile import TemporaryDirectory
        from importlib.util import module_from_spec, spec_from_file_location
        spec = spec_from_file_location("role_sandbox", radar_case.SKILLS / "radar-lead/scripts/role_sandbox.py")
        sandbox = module_from_spec(spec)
        spec.loader.exec_module(sandbox)
        with TemporaryDirectory() as runtime:
            argv = sandbox.command(Path(runtime), case / "scratch" / role, case / role, "/usr/bin/python3")
            driver = ("import sys; from pathlib import Path; sys.path.insert(0, sys.argv.pop(1)); "
                      "import radar_case; radar_case.RESEARCH = Path(sys.argv.pop(1)); sys.exit(radar_case.main())")
            result = subprocess.run([*argv, "-B", "-c", driver, str(radar_case.REPO / "scripts"),
                                     str(case.parent.parent), *args], capture_output=True, text=True)
            assert result.returncode == 0, result.stderr
            return json.loads(result.stdout)

    def submit(role, model):
        prompt = radar_case.prompt("draft-0001", "001", role, model)
        assert "Maintain one draft" in prompt
        directory = case / role
        evidence = directory / "evidence" / "source.txt"
        evidence.parent.mkdir()
        evidence.write_text("Neutral fixture receipt\n")
        receipt = {"path": "evidence/source.txt", "sha256": digest(evidence)}
        work = {d: {"finding": "Fixture observation.", "source_locator": "fixture observation", "evidence_grade": "BOUND", "work_state": "COMPLETE",
                    "missing_fact": None, "routes": [], "next_permitted_route": None, "evidence": [receipt]}
                for d in WORK_DIMENSIONS}
        draft = {"record": record("alias-a"), "research": work}
        if role == "adjudicator":
            draft["decision"] = {"status": "ACCEPTED", "basis": "Checked the fixture.",
                                 "reviewed_dimensions": list(RESEARCH_FIELDS), "evidence": [receipt],
                                 "resolutions": {}}
        path = case / "scratch" / role / "submission.json"
        path.write_text(json.dumps(draft))
        isolated_cli(role, "render", str(directory))
        assert not radar_case.lint(directory, "alias-a")
        draft["execution_notes"] = "One collection attempt timed out."
        path.write_text(json.dumps(draft))
        radar_case.radar_submission.render(directory, path)
        assert draft["execution_notes"] in (directory / "SUMMARY.md").read_text()
        return path

    draft = submit("auditor1", "model-a")
    submit("auditor2", "model-b")
    path = case / "auditor1" / "SUMMARY.md"
    generated = path.read_bytes()
    path.write_text("Operating stop.")
    with pytest.raises(ValueError, match="preserve"):
        radar_case.radar_submission.render(path.parent, draft)
    assert radar_case.seal("draft-0001", "001")["phase"] == "HOLD"
    path.write_bytes(generated)
    assert radar_case.seal("draft-0001", "001")["phase"] == "SEALED"
    with pytest.raises(ValueError, match="sealed"):
        radar_case.radar_submission.render(path.parent, draft)
    submit("adjudicator", "model-strong")
    assert isolated_cli("adjudicator", "check", "--run", "draft-0001", "--case", "001", "--dry-run")["ready"]
    assert radar_case.check("draft-0001", "001")["phase"] == "CHECKED"
    review(case)
    assert radar_pass.progress(out, snapshot)["by_state"] == {"REVIEW_ACCEPTED": 1, "UNSTARTED": 1}
    assert radar_case.land("draft-0001")[0]["phase"] == "LANDED"
    assert fake.rows["alias-a"]["row"]["status"] == "FALSE_POSITIVE"
    export()
    assert radar_pass.progress(out, snapshot)["verified_and_landed"] == 1
    fake.rows["alias-a"]["row"]["repo"] = "changed/project"
    export()
    assert radar_pass.progress(out, snapshot)["by_state"] == {"NEEDS_RECHECK": 1, "UNSTARTED": 1}


def test_sealing_rejects_links_before_changing_file_permissions(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("leader")
    before = outside.stat().st_mode
    lane = tmp_path / "auditor1"
    lane.mkdir()
    (lane / "receipt.txt").symlink_to(outside)
    with pytest.raises(ValueError, match="linked"):
        radar_case.freeze(lane)
    assert outside.stat().st_mode == before


def focused_pair(tmp_path, value=None, blind_verdict=None):
    run = 'focus'
    roster = radar_case.roster()
    roster['primary'] = ['primary-model']
    radar_case.write(radar_case.MODELS, roster)
    manifest = tmp_path / 'focus.txt'
    manifest.write_text('alias-a\n')
    radar_case.prepare(run, manifest, 'leader', '2026-10-14T00:00:00Z', fetch=False)
    c = radar_case.case_dir(run, '001')
    value = value or record('alias-a', ai_marker={'state': 'UNKNOWN'}, ai_on_bic=None)
    src = c / 'inputs/source.json'
    src.write_text('{"official_fixture": true}\n')
    pin = {'path': str(src), 'sha256': digest(src)}
    radar_case.write(c / 'inputs/SOURCES.json', {'sources': [{'id': IDS['alias-a'], 'retained': True,
                                                             'file': src.name, 'sha256': pin['sha256']}]})
    radar_case.prompt(run, '001', 'auditor1', 'primary-model')
    radar_case.prompt(run, '001', 'factcheck', 'model-a')
    draft = {'record': value, 'research': {k: {'finding': 'Documented fixture observation.', 'source_locator': 'official_fixture', 'evidence': [pin],
             'work_state': 'COMPLETE', 'evidence_grade': 'BOUND', 'routes': [],
             'next_permitted_route': None, 'missing_fact': None} for k in WORK_DIMENSIONS}}
    path = c / 'scratch/auditor1/submission.json'
    radar_case.write(path, draft)
    radar_case.radar_submission.render(c / 'auditor1', path)
    facts = {k: value.get(k) for k in radar_case.radar_focus.KEYS}
    facts.update(verdict=blind_verdict or value['verdict'], ai_marker_state='UNKNOWN',
                 fix_ai_marker_state='UNKNOWN', missing_fact=None, basis='Checked fixture document.', evidence=[pin])
    radar_case.write(c / 'factcheck/facts.json', facts)
    return c, pin


def test_primary_and_blind_review_to_landing(env, tmp_path):
    fake, _ = env
    c, pin = focused_pair(tmp_path)
    assert radar_case.seal('focus', '001')['phase'] == 'CHECKED'
    with pytest.raises(ValueError, match='sealed|frozen'):
        radar_case.prompt('focus', '001', 'factcheck', 'model-b')
    with pytest.raises(ValueError):
        radar_case.prompt('focus', '001', 'reviewer', 'model-b')
    radar_case.prompt('focus', '001', 'reviewer', 'model-a')
    radar_case.write(c / 'reviewer/review.json', {'decision': 'ACCEPT', 'basis': 'Checked the source.',
                    'evidence': [pin], 'reviewed_dimensions': list(RESEARCH_FIELDS)})
    assert radar_case.land('focus')[0]['phase'] == 'LANDED'
    assert len(fake.assessments) == 3
    assert radar_case.read(c / 'reviewer/decision.json')['accepted_role'] == 'auditor1'
    patch = radar_case.read(c / 'land/patch.jsonl')
    accepted = patch['row']['causal_research']
    assert accepted == radar_case.read(c / 'auditor1/record.json')
    archive = radar_case.radar_dossier
    bundle = patch['source_bundle']
    assert archive.unpack(accepted, bundle) == {pin['sha256']: Path(pin['path']).read_bytes()}
    assert {claim['dimension'] for claim in bundle['claims']} == set(WORK_DIMENSIONS) | {'review'}
    reviewer = next(v for v in fake.assessments.values() if v['metadata']['role'] == 'reviewer')
    assert reviewer['metadata']['reviewed_manifest_sha256'] == archive.fingerprint(archive.manifest_of(bundle))


def test_material_disagreement_cannot_use_the_direct_path(env, tmp_path):
    c, _ = focused_pair(tmp_path, blind_verdict='EVIDENCE_GAP')
    assert radar_case.seal('focus', '001')['phase'] == 'EXPANDED'
    assert not (c / 'gate.json').exists()
    with pytest.raises(ValueError):
        radar_case.prompt('focus', '001', 'reviewer', 'model-strong')
    radar_case.prompt('focus', '001', 'auditor2', 'model-b')
    (c / 'inputs/source.json').write_text('changed')
    with pytest.raises(ValueError, match='changed'):
        radar_case.seal('focus', '001')


def test_bundle_retains_neutral_citations_also_sealed_as_the_authors_evidence(env, tmp_path):
    c, pin = focused_pair(tmp_path)
    primary = c / 'auditor1'
    evidence = primary / 'evidence'
    evidence.mkdir(exist_ok=True)
    draft = radar_case.read(primary / 'submission.json')
    index = radar_case.read(c / 'inputs/SOURCES.json')
    for name in ('release', 'unverified', 'failed'):
        path = c / 'inputs' / name
        path.write_text(name)
        (evidence / name).write_text('different' if name == 'unverified' else name)
        draft['research']['versions']['evidence'].append({'path': str(path), 'sha256': digest(path)})
        if name == 'failed':
            index['sources'].append({'file': name, 'retained': False})
    radar_case.write(c / 'inputs/SOURCES.json', index)
    src = c / 'scratch/auditor1/submission.json'
    radar_case.write(src, draft)
    radar_case.radar_submission.render(primary, src)
    assert radar_case.seal('focus', '001')['phase'] == 'CHECKED'
    radar_case.write(c / 'reviewer/review.json', {'basis': 'Checked the original release.', 'evidence': [pin]})
    bundle = radar_case.case_bundle(c, draft['record'])
    assert set(bundle['blobs']) == {pin['sha256'], digest(c / 'inputs/release')}


def test_return_archives_direct_review_before_independent_escalation(env, tmp_path):
    c, pin = focused_pair(tmp_path)
    radar_case.seal('focus', '001')
    radar_case.prompt('focus', '001', 'reviewer', 'model-a')
    radar_case.write(c / 'reviewer/review.json', {'decision': 'RETURN', 'basis': 'Alias conflict.',
                    'evidence': [pin], 'next_question': 'Which alias is keyed?'})
    assert radar_case.land('focus')[0]['phase'] == 'RETURNED'
    assert radar_case.reopen('focus', '001')['phase'] == 'EXPANDED'
    assert (c / 'reviewer-v1/review.json').exists() and not (c / 'gate.json').exists()
    blind_prompt = radar_case.prompt('focus', '001', 'auditor2', 'model-b', 'magpie-documents')
    assert 'Alias conflict.' not in blind_prompt and 'Which alias is keyed?' not in blind_prompt


def test_adjudicator_sees_which_sealed_fields_disagree(env, tmp_path):
    c, _ = focused_pair(tmp_path, blind_verdict='EVIDENCE_GAP')
    assert radar_case.seal('focus', '001')['phase'] == 'EXPANDED'
    role = 'auditor2'
    assignment = radar_case.prompt('focus', '001', role, 'model-b', host='magpie-documents')
    assert 'Sealed auditor differences' not in assignment
    draft = radar_case.read(c / 'auditor1/submission.json')
    draft['record']['verdict'] = 'EVIDENCE_GAP'
    source = c / 'scratch' / role / 'submission.json'
    radar_case.write(source, draft)
    radar_case.radar_submission.render(c / role, source)
    assert radar_case.seal('focus', '001')['phase'] == 'SEALED'
    assignment = radar_case.prompt('focus', '001', 'adjudicator', 'model-strong', host='magpie-documents')
    assert 'Sealed auditor differences by resolution dimension: {"advisory": ["verdict"]}' in assignment
    assert f'{json.dumps([*radar_case.CAUSAL_DIMENSIONS, "residual"])} in decision.reviewed_dimensions' in assignment
    assert 'input_quality finding belongs only in decision.resolutions' in assignment


def test_expanded_documents_require_blind_evidence_and_can_land(env, tmp_path):
    fake, _ = env
    c, pin = focused_pair(tmp_path, blind_verdict='EVIDENCE_GAP')
    assert radar_case.seal('focus', '001')['phase'] == 'EXPANDED'
    draft = radar_case.read(c / 'auditor1/submission.json')
    def render(role, model, value):
        radar_case.prompt('focus', '001', role, model)
        path = c / 'scratch' / role / 'submission.json'
        radar_case.write(path, value)
        radar_case.radar_submission.render(c / role, path)
    render('auditor2', 'model-b', draft)
    assert radar_case.seal('focus', '001')['phase'] == 'SEALED'
    decision = {'status': 'ACCEPTED', 'basis': 'The primary document settles the open identity question.',
                'reviewed_dimensions': list(RESEARCH_FIELDS), 'resolutions': {}, 'evidence': [pin]}
    render('adjudicator', 'model-strong', {**draft, 'decision': decision})
    assert not radar_case.check('focus', '001', dry_run=True)['ready']
    decision['evidence'].append({'path': str(c / 'factcheck/facts.json'), 'sha256': digest(c / 'factcheck/facts.json')})
    decision['resolutions'] = {'ai': {'claims': {'auditor1': 'No marker.', 'auditor2': 'No marker.',
                                                  'blind': 'Insufficient authorship evidence.'},
                                      'observation': 'The original document names the author.',
                                      'reasoning': 'The full reports checked the same change.',
                                      'conclusion': 'No disclosure on this change.', 'evidence': [pin]}}
    render('adjudicator', 'model-strong', {**draft, 'decision': decision})
    assert radar_case.check('focus', '001')['phase'] == 'CHECKED'
    resolution = radar_case.read(c / 'decisions.json')['reduction']['cases']['alias-a']['resolutions']['ai']
    assert resolution['blind_claim'] == decision['resolutions']['ai']['claims']['blind']
    assert set(resolution['claims']) == {'auditor1', 'auditor2'}
    assert radar_case.read(c / 'adjudicator/decision.json')['resolutions'] == decision['resolutions']
    radar_case.prompt('focus', '001', 'reviewer', 'model-strong')
    radar_case.write(c / 'reviewer/review.json', {'decision': 'RETURN', 'basis': 'Only the release is credited.',
                                                 'evidence': [pin], 'next_question': 'Which change was credited?'})
    assert radar_case.land('focus')[0]['phase'] == 'RETURNED'
    assert radar_case.reopen('focus', '001')['phase'] == 'SEALED'
    continuation = radar_case.prompt('focus', '001', 'adjudicator', 'model-strong', 'magpie-documents')
    assert 'Only the release is credited.' in continuation and 'Which change was credited?' in continuation
    assert radar_case.check('focus', '001')['phase'] == 'CHECKED'
    review_prompt = radar_case.prompt('focus', '001', 'reviewer', 'model-strong', 'magpie-documents')
    assert 'Only the release is credited.' in review_prompt and 'Which change was credited?' in review_prompt
    radar_case.write(c / 'reviewer/review.json', {'decision': 'ACCEPT', 'basis': 'Source independently checked.',
                                                 'evidence': [pin]})
    assert radar_case.land('focus')[0]['phase'] == 'LANDED'
    assert len(fake.assessments) == 5


def test_blind_document_keeps_legacy_summary_in_the_basis(env, tmp_path):
    c, _ = focused_pair(tmp_path)
    assignment = radar_case.prompt('focus', '001', 'factcheck', 'model-a', host='magpie-documents')
    assert 'case_summary' not in assignment
    facts = radar_case.read(c / 'factcheck/facts.json')
    summary = 'The source separately credits the repair.'
    facts['details'] = {'case_summary': summary, 'minimum_fix_set': []}
    reply = tmp_path / 'reply.json'
    radar_case.write(reply, {'model': 'model-a', 'status': 'completed', 'output': [
        {'type': 'message', 'content': [{'type': 'output_text', 'text': json.dumps(facts)}]}]})
    result = radar_case.receive_document(c, 'factcheck', reply, digest(c / 'assignments/factcheck.md'))
    assert (c / 'scratch/factcheck' / result['received']).read_bytes() == reply.read_bytes()
    assert radar_case.read(c / 'factcheck/facts.json') == {
        **facts, 'details': {'minimum_fix_set': []}, 'basis': facts['basis'] + '\n\n' + summary}


def test_document_assignment_and_prose_operating_stop(env, tmp_path):
    c, _ = focused_pair(tmp_path)
    body = radar_case.prompt('focus', '001', 'factcheck', 'model-a', host='magpie-documents')
    assert 'leader owns all retrieval, file writes' in body and 'radar_git.py' not in body
    assert 'Set class_id to the exact ledger ID alias-a' in body
    assert 'the vulnerable behavior first enters the tree in an AI-attributed change' in body
    assert 'the human origin is `flaw_origin`' in body
    assert 'a trailer credits the release as a whole' in body
    assert 'top-level missing_dimensions' in body
    reply = tmp_path / 'reply.json'
    radar_case.write(reply, {'model': 'model-a', 'status': 'completed', 'output': [{'type': 'message', 'content': [
        {'type': 'output_text', 'text': '# Handoff\n**Status: NOT DELIVERED. Operating stop: unavailable input.**'}]}]})
    key = digest(c / 'assignments/factcheck.md')
    assert radar_case.receive_document(c, 'factcheck', reply, key)['phase'] == 'STOPPED'
    assert (c.parent / 'STOP').is_file() and list((c / 'scratch/factcheck').glob('response-*.json'))
    with pytest.raises(ValueError, match='active focused batch'):
        radar_case.receive_document(c, 'factcheck', reply, key)


def test_focused_negatives_have_a_repeatable_full_audit_sample(env, tmp_path):
    from hashlib import sha256
    c, _ = focused_pair(tmp_path)
    info = radar_case.read(c / 'case.json')
    value = radar_case.read(c / 'auditor1/record.json')
    facts = radar_case.read(c / 'factcheck/facts.json')
    work = radar_case.read(c / 'auditor1/research.json')['research']
    sampled = next(f'case-{n}' for n in range(100) if int(sha256(f'case-{n}'.encode()).hexdigest(), 16) % 10 == 0)
    for row in (info, value, facts):
        row['class_id'] = sampled
    result = radar_case.radar_focus.route(c, info, value, work, facts)
    assert result == {'path': 'expanded', 'reasons': ['negative quality-control sample']}
    assert radar_case.radar_focus.route(c, info, value, work, facts) == result
    value.update(fixed_release='2.0', affected_versions=['1.0'])
    facts.setdefault('details', {}).update(fixed_release='2.1', fixed_versions=['2.1'])
    assert radar_case.radar_focus.route(c, info, value, work, facts) == result
    # Historical dossiers still route these differences to the full second report.
    del info['contract']['attribution_first']
    result = radar_case.radar_focus.route(c, info, value, work, facts)
    assert result == {'path': 'expanded', 'reasons': ['affected_versions only in primary record',
                      'fixed_release differs', 'fixed_versions only in blind facts']}
    facts['details']['affected_versions'] = '1.0'
    reasons = radar_case.radar_focus.route(c, info, value, work, facts)['reasons']
    assert reasons == ['fixed_release differs', 'fixed_versions only in blind facts']
    facts['details']['affected_versions'] = '< 1.0'
    assert 'affected_versions differs' in radar_case.radar_focus.route(c, info, value, work, facts)['reasons']


def test_return_after_full_adjudication_keeps_the_prior_direct_review(env):
    _, prepare = env
    prepare('alias-a')
    case = checked('001', record('alias-a'))
    first = case / 'reviewer-v1'
    first.mkdir()
    (first / 'review.json').write_text('original direct review')
    review(case, 'RETURN')
    assert radar_case.land('pilot')[0]['phase'] == 'RETURNED'
    assert radar_case.reopen('pilot', '001')['reopened'] == 2
    assert (first / 'review.json').read_text() == 'original direct review'
    assert (case / 'reviewer-v2/review.json').is_file()


def test_pass_requires_bound_source_review_for_superseding_withdrawal(tmp_path):
    import radar_pass
    previous = {"status": "FALSE_POSITIVE"}
    current = {**previous, "causal_research": {"withdrawal_review": {"CVE-2025-12345": {}}}}
    checksum = ledger_store.sha256(ledger_store.raw_row(current))
    before = {"revision": 3, "row": previous, "checksum": "prior", "change_set_id": "original"}
    after = {"revision": 4, "row": current, "checksum": checksum, "source_assessment_ids": ["review"]}
    review_text = json.dumps({"decision": "ACCEPT", "row_sha256": checksum, "basis": "Checked the issuer."})
    response = {"model": "reviewer-model", "status": "completed", "output": [{"type": "message", "content": [
        {"type": "output_text", "text": review_text}]}]}
    assessment = {"assessment_id": "review", "base_ledger_revision": 3, "base_row_checksum": "prior",
                  "metadata": {"kind": "withdrawal_review"}, "model_name": "reviewer-model",
                  "raw_output": json.dumps(response)}
    info = {"class_id": "case", "roles": {"reviewer": {"model": "reviewer-model"}}}
    history = {"class_id": "case", "versions": [before, after], "assessments": [assessment]}
    (tmp_path / "land").mkdir()
    def verified():
        radar_case.write(tmp_path / "land/followup-history.json", history)
        return radar_pass.reviewed_followup(tmp_path, info, before, previous, current)
    assert verified()
    after["source_assessment_ids"] = []
    assert not verified()
    after["source_assessment_ids"] = ["review"]
    assessment["base_row_checksum"] = "elsewhere"
    assert not verified()


def test_neutral_packet_preserves_the_issuer_and_distributor_records(tmp_path):
    def fetch(advisory, path, *, issuer=False):
        body = {"replacedBy": ["CVE-2025-10001"]} if issuer else {"description": "Original claim"}
        radar_case.write(path, body)
        return {"file": path.name, "sha256": digest(path), "retained": True}
    folder = tmp_path / "sources"
    radar_case.neutral_packet(folder, {"class_id": "test", "advisory_ids": ["CVE-2025-10002", "GHSA-abcd-1234-5678"]},
                              "2026-01-01", fetch)
    entries = radar_case.read(folder / "SOURCES.json")["sources"]
    assert [radar_case.read(folder / e["file"]) for e in entries] == [
        {"description": "Original claim"}, {"replacedBy": ["CVE-2025-10001"]}, {"description": "Original claim"}]


def test_cna_links_are_evidence_until_the_identity_is_confirmed(tmp_path):
    cve, other = 'CVE-2026-63088', 'CVE-2026-63306'
    known, linked = 'GHSA-4mcc-p83c-r77q', 'GHSA-xhww-5g9p-vvq5'
    base = 'https://github.com/Owner/Project/security/advisories/'
    def fetch(ident, path, *, issuer=False, repo=None):
        if issuer:
            urls = [base + known, base + linked, base.lower() + linked + '#history',
                    base.replace('github.com', 'github.com.example.org') + 'GHSA-8888-9999-aaaa']
            body = {'cveMetadata': {'cveId': ident}, 'containers': {'cna': {'references': [{'url': u} for u in urls]}}}
        else:
            body = {'ghsa_id': ident} if repo else {}
        radar_case.write(path, body)
        return {'file': path.name, 'sha256': digest(path), 'retained': True}
    folder = tmp_path / 'inputs'
    row = {'class_id': 'case', 'repo': 'Owner/Project', 'advisory_ids': [cve, known, other]}
    radar_case.neutral_packet(folder, row, 'cutoff', fetch)
    sources = radar_case.read(folder / 'SOURCES.json')['sources']
    referenced = [s for s in sources if 'referenced_by' in s]
    assert [(s['id'], s['referenced_by']) for s in referenced] == [(linked, sorted([cve, other]))]
    assert radar_case.read(folder / referenced[0]['file']) == {'ghsa_id': linked}
    assert len([s for s in sources if s['id'] == known]) == 2
    assert list(radar_case.cna_repository_advisories(folder / f'00-{cve}-CNA.json', other)) == []


def test_public_review_priority_and_post_freeze_fold(env, tmp_path, monkeypatch):
    import radar_pass
    fake, _ = env
    site = tmp_path / 'site.json'
    radar_case.write(site, {'snapshot': {'generated_at': '2026-11-29', 'ledger_reviewed': 1},
                            'cases': [{'case_id': IDS['alias-b'].upper()}]})
    monkeypatch.setattr(radar_pass, 'PUBLIC_DATA', site)
    rows = [item['row'].copy() for item in fake.rows.values()]
    ledger, out = tmp_path / 'ledger', tmp_path / 'pass'
    def save():
        ledger.write_text(''.join(json.dumps(row) + '\n' for row in rows))
    save()
    radar_pass.freeze(out, ledger, '2026-11-29T00:00:00Z', 1)
    assert radar_pass.next_case(out, ledger, 'leader', fetch=False)['class_id'] == 'alias-b'
    rows[1]['duplicate_of_class_id'] = 'alias-a'
    rows[0]['advisory_ids'] = list(IDS.values())
    save()
    report = radar_pass.progress(out, ledger)
    assert report['canonical'] == 2 and report['ledger']['canonical'] == 1
    assert report['by_state'] == {'UNSTARTED': 1, 'FOLDED': 1}
    assert report['identity']['invalid_folds'] == {}
    assert report['publication']['by_pass_state'] == {'UNSTARTED': 1}
    assert radar_pass.next_case(out, ledger, 'leader', fetch=False)['class_id'] == 'alias-a'


def test_reconciliation_counts_unique_reviewed_pages_and_exposes_conflicts():
    import radar_pass
    def row(*ids, status='AI_ROOT_CAUSE', target=None):
        return {'status': status, 'advisory_ids': ids, 'duplicate_of_class_id': target}
    rows = {'a': row('a1', 'a2'), 'b': row('b1', 'shared'), 'c': row('C1', 'SHARED'),
            'd': row('d1'), 'e': row('e1', status='NOT_AI'), 'old': row('a2', target='a'),
            'broken': row('orphan', target='absent')}
    public = {'snapshot': {'generated_at': 'yesterday', 'ledger_reviewed': 3},
              'cases': [{'case_id': 'A1', 'aliases': ['A2']}, {'case_id': 'SHARED'},
                        {'case_id': 'b1', 'aliases': ['missing']}, {'case_id': 'E1'}]}
    result = radar_pass.reconcile(rows, public, {'a': 'VERIFIED_AND_LANDED', 'b': 'VERIFIED_BLOCKED'})
    assert result['ledger']['canonical'] == result['ledger']['terminal'] == 5
    assert result['ledger']['ai_positive'] == 4
    assert result['publication']['by_pass_state'] == {'VERIFIED_AND_LANDED': 1, 'UNRESOLVED_IDENTITY': 2,
                                                      'OUTSIDE_PASS': 1}
    assert result['publication']['reviewed_and_landed_this_pass'] == 1
    assert result['identity'] == {'shared_ledger_ids': {'SHARED': ['b', 'c']}, 'invalid_folds': {'broken': 'absent'},
                                  'missing_public_ids': {'b1': ['MISSING']}, 'unresolved_public_pages': {'SHARED': ['b', 'c']},
                                  'multiple_pages_per_case': {}, 'public_cases_no_longer_positive': ['e']}


def test_next_prefers_priority_and_resumes_without_a_second_claim(env, tmp_path):
    import radar_pass
    fake, _ = env
    ledger = tmp_path / 'ledger.jsonl'
    ledger.write_text(''.join(json.dumps(v['row']) + '\n' for v in fake.rows.values()))
    out = tmp_path / 'series'
    radar_pass.freeze(out, ledger, '2026-11-29T00:00:00Z', 1)
    (out / 'priority.txt').write_text('alias-b\nalias-a\n')
    first = radar_pass.next_case(out, ledger, 'leader', fetch=False)
    assert first['class_id'] == 'alias-b'
    assert radar_pass.next_case(out, ledger, 'leader', fetch=False) == first
    directory = radar_case.case_dir(first['run'], first['case'])
    radar_case.set_state(directory, 'HOLD', stage='evidence', problems=['ai', 'bic'])
    research = {key: {'next_permitted_route': key, 'routes': [
        {'id': key, 'source': 'Publisher records', 'question': question}]}
        for key, question in [('ai', 'Who authored it?'), ('bic', 'Which change introduced it?')]}
    radar_case.write(directory / 'auditor1/research.json', {'research': research})
    held = radar_pass.next_case(out, ledger, 'leader', fetch=False)
    assert held['open_question'] == 'Which change introduced it?'
    assert [source['dimension'] for source in held['next_sources']] == ['bic', 'ai']
    assert fake.calls.count('get') == 1
    (radar_case.run_dir(first['run']) / 'STOP').write_text('Operating stop')
    other = radar_pass.next_case(out, ledger, 'leader', fetch=False)
    assert other['class_id'] == 'alias-a'
    assert fake.calls.count('get') == 2


def test_agreed_researched_gap_can_land_without_a_positive_or_negative_verdict(env, tmp_path):
    import radar_pass
    fake, _ = env
    value = blocked('alias-a')
    value.update(ai_on_bic=None, fix_shas=[], fix_ai_marker={'state': 'UNKNOWN'})
    c, pin = focused_pair(tmp_path, value)
    draft = radar_case.read(c / 'auditor1/submission.json')
    question = value['remaining_gap']
    draft['research']['ai'].update(evidence_grade='UNRESOLVED', missing_fact=question, routes=[{
        'id': 'upstream', 'question': question, 'source': 'Maintainer record',
        'evidence_type': 'release record', 'status': 'UNAVAILABLE',
        'observation': 'The maintainer record identifies no public fix object.', 'evidence': [pin]}])
    src = c / 'scratch/auditor1/submission.json'
    radar_case.write(src, draft)
    radar_case.radar_submission.render(c / 'auditor1', src)
    facts = radar_case.read(c / 'factcheck/facts.json')
    facts.update(missing_fact=question, missing_dimensions=['bic'])
    info = radar_case.read(c / 'case.json')
    assert radar_case.radar_focus.route(c, info, value, draft['research'], facts)['path'] == 'expanded'
    facts['missing_dimensions'] = ['ai']
    radar_case.write(c / 'factcheck/facts.json', facts)
    assert radar_case.seal('focus', '001')['phase'] == 'CHECKED'
    radar_case.prompt('focus', '001', 'reviewer', 'model-a')
    radar_case.write(c / 'reviewer/review.json', {'decision': 'ACCEPT', 'basis': 'Both readings lack the public fix object.',
                    'evidence': [pin], 'reviewed_dimensions': list(RESEARCH_FIELDS)})
    state = radar_case.land('focus')[0]
    row = fake.rows['alias-a']['row']
    assert state['status'] == row['status'] == 'BLOCKED'
    assert radar_pass.review_state(c, radar_case.read(c / 'case.json'), state, row) == 'VERIFIED_BLOCKED'


def test_prepare_retries_the_real_ledger_receipt_path(tmp_path, monkeypatch):
    import subprocess
    monkeypatch.setattr(radar_case, 'RESEARCH', tmp_path / 'research')
    monkeypatch.setattr(claims, 'DEFAULT_CLAIMS', tmp_path / 'claims.jsonl')
    original_run = subprocess.run
    reads = []
    def run(argv, *args, **kwargs):
        if not any(str(arg).endswith('ledger_store.py') for arg in argv):
            return original_run(argv, *args, **kwargs)
        reads.append(argv[-1])
        if len(reads) == 1:
            return subprocess.CompletedProcess(argv, 1, '', 'temporary read failure')
        value = {'revision': 1, 'change_set_id': 'initial',
                 'row': {'class_id': 'alias-a', 'advisory_ids': [IDS['alias-a']], 'status': 'UNANALYZED'}}
        return subprocess.CompletedProcess(argv, 0, json.dumps(value), '')
    monkeypatch.setattr(subprocess, 'run', run)
    manifest = tmp_path / 'manifest.txt'
    manifest.write_text('alias-a\n')
    args = ('source-run', manifest, 'leader', '2026-11-29T00:00:00Z')
    with pytest.raises(ValueError, match='ledger get failed'):
        radar_case.prepare(*args, fetch=False)
    case = radar_case.case_dir('source-run', '001')
    assert radar_case.state_of(case)['phase'] == 'PREPARING'
    assert radar_case.prepare(*args, fetch=False)[0]['phase'] == 'PREPARED'
    assert radar_case.cases('source-run') == [case]
    assert reads == ['alias-a', 'alias-a']
    assert sorted(p.name for p in (case / 'land/receipts').glob('*.json')) == ['000-get.json', '001-get.json']


@pytest.mark.parametrize('returned_id,retained', [('GHSA-2222-3333-4444', True), ('GHSA-5555-6666-7777', False)])
@pytest.mark.parametrize('global_status', [200, 404])
def test_keep_global_and_public_repository_advisories(tmp_path, monkeypatch, returned_id, retained, global_status):
    import io
    import urllib.error
    target = 'GHSA-2222-3333-4444'
    requests = []
    class Opener:
        def open(self, request, timeout):
            requests.append(request)
            if '/repos/' not in request.full_url and global_status == 404:
                raise urllib.error.HTTPError(request.full_url, 404, 'Not Found', {}, io.BytesIO(b'{}'))
            body = {'ghsa_id': target} if '/repos/' not in request.full_url else {'ghsa_id': returned_id, 'state': 'published'}
            response = io.BytesIO(json.dumps(body).encode())
            response.status = 200
            return response
    monkeypatch.setenv('GITHUB_TOKEN', 'fixture-only')
    monkeypatch.setattr(radar_case.time, 'sleep', lambda _: None)
    monkeypatch.setattr(radar_case.urllib.request, 'build_opener', lambda *_: Opener())
    dest = tmp_path / 'inputs'
    radar_case.neutral_packet(dest, {'class_id': 'one', 'advisory_ids': [target], 'repo': 'Owner/Project'}, 'cutoff', radar_case.fetch_advisory)
    sources = radar_case.read(dest / 'SOURCES.json')['sources']
    assert [s['status'] for s in sources] == [global_status, 200]
    assert [s['retained'] for s in sources] == [global_status == 200, retained]
    assert requests[-1].full_url.endswith('/repos/Owner/Project/security-advisories/' + target)
    assert not requests[-1].has_header('Authorization')
    assert all(digest(dest / s['file']) == s['sha256'] for s in sources)


def test_compare_identity_vocabulary_before_freezing_blind_facts(env, tmp_path):
    c, _ = focused_pair(tmp_path)
    info = radar_case.read(c / 'case.json')
    facts = radar_case.read(c / 'factcheck/facts.json')
    facts['details'] = {'identity_class': 'CVE/GHSA alias pair'}
    with pytest.raises(ValueError, match='blind identity_class'):
        radar_case.radar_focus.validate_facts(c, info, facts)
    facts['details'] = {'disclosure_convention': 'Github CNA'}
    with pytest.raises(ValueError, match='blind disclosure_convention'):
        radar_case.radar_focus.validate_facts(c, info, facts)
    facts['details'] = {'identity_class': 'HUMAN_GH_NOREPLY'}
    radar_case.radar_focus.validate_facts(c, info, facts)
    with pytest.raises(ValueError, match='unknown blind detail fields: first_published_package'):
        radar_case.radar_focus.validate_facts(c, info, {**facts, 'details': {'first_published_package': '2.1'}})
    compare = radar_case.radar_focus.comparable_details
    assert compare({'identity_class': 'human-gh-noreply'}) == compare(facts['details'])
    assert compare({'identity_class': 'PLACEHOLDER'}) != compare(facts['details'])


def test_document_import_preserves_authored_judgments_and_rejects_ambiguous_identity():
    ids = ['CVE-2099-1222', 'GHSA-2222-3333-4444']
    info = {'class_id': 'one', 'advisory_ids': ids}
    states = [{'id': ids[1], 'state': 'ACTIVE'}, {'id': ids[0], 'state': 'REJECTED'}]
    record = {'class_id': 'one', 'advisory_disposition': 'REJECTED', 'advisory_aliases': states,
              'verdict': 'EVIDENCE_GAP', 'remaining_gap': 'Introducing author unknown.'}
    raw = {'record': {**record, 'research': {'ai': {'finding': 'Repair attribution only.'}}}}
    original = copy.deepcopy(raw)
    result = radar_case.document_submission(raw, info)
    assert raw == original
    assert result == {'record': {**record, 'advisory_ids': ids}, 'research': raw['record']['research']}
    for invalid in ({'class_id': 'different'}, {'advisory_aliases': states[:1]},
                    {'advisory_aliases': states + states}, {'advisory_disposition': 'ACTIVE'},
                    {'advisory_ids': ids[::-1]}):
        with pytest.raises(ValueError):
            radar_case.document_submission({'record': {**raw['record'], **invalid}}, info)
    with pytest.raises(ValueError, match='two research sidecars'):
        radar_case.document_submission({**raw, 'research': {}}, info)


@pytest.mark.parametrize('review_state', ['SEALED', 'CHECKED', 'REVIEW_ACCEPTED', 'RESEARCH_BLOCKED'])
def test_next_finishes_ready_reviews_before_collecting_more_sources(env, tmp_path, monkeypatch, review_state):
    import radar_pass
    fake, prepare = env
    prepare('alias-a', 'alias-b')
    a, b = radar_case.cases('pilot')
    radar_case.set_state(a, 'HOLD', next='Gather the remaining public source.')
    phase = 'CHECKED' if review_state in ('REVIEW_ACCEPTED', 'RESEARCH_BLOCKED') else review_state
    radar_case.set_state(b, phase, next='Prompt the next assigned reviewer.')
    out = tmp_path / 'pass'
    out.mkdir()
    radar_case.write(out / 'pass.json', {})
    (out / 'priority.txt').write_text('alias-a\n')
    rows = [('pilot', 'alias-a', 'HOLD', a, fake.rows['alias-a']['row']),
            ('pilot', 'alias-b', review_state, b, fake.rows['alias-b']['row'])]
    monkeypatch.setattr(radar_pass, 'pass_cases', lambda *_: rows)
    selection = radar_pass.next_case(out, tmp_path / 'snapshot', 'leader', fetch=False)
    assert selection['class_id'] == 'alias-b'
    assert ('Land the existing' in selection['next']) == (review_state in ('REVIEW_ACCEPTED', 'RESEARCH_BLOCKED'))
    assert radar_case.state_of(a)['phase'] == 'HOLD'


def test_render_reports_every_missing_finding_pin_even_with_route_citations(env, tmp_path):
    c, pin = focused_pair(tmp_path)
    draft = radar_case.read(c / 'auditor1/submission.json')
    for dim in ('ai', 'fix'):
        del draft['research'][dim]['evidence']
        draft['research'][dim]['routes'] = [{'evidence': [pin]}]
    with pytest.raises(ValueError, match='finding-level evidence pins.*ai, fix'):
        radar_case.radar_submission.documents(draft, False)


def test_document_delivery_separates_progress_and_preserves_stops():
    parse = radar_case.radar_focus.reply_object

    def message(phase, text):
        return {'type': 'message', 'phase': phase, 'content': [{'type': 'output_text', 'text': text}]}

    progress = message('commentary', 'Checking the original sources.')
    final = message('final_answer', '{"return":"The original source is missing."}')
    response = {'status': 'completed', 'output': [progress, final]}
    assert parse(response) == {'return': 'The original source is missing.'}
    for msgs in ([progress], [progress, final, final], [progress, message('final_answer', 'No record')]):
        with pytest.raises(ValueError, match='invalid document reply'):
            parse({**response, 'output': msgs})
    duplicate = '{"claims":{"auditor2":"first","auditor2":"second"}}'
    for msgs in ([progress, message('final_answer', duplicate)], [message(None, duplicate)]):
        with pytest.raises(ValueError, match="duplicate JSON key 'auditor2'"):
            parse({**response, 'output': msgs})
    with pytest.raises(ValueError, match='incomplete'):
        parse({**response, 'status': 'incomplete'})
    for warning in (message('commentary', '{"stop":"source access stopped"}'),
                    message('commentary', 'Operating stop: source access stopped.'),
                    {'type': 'message', 'phase': 'commentary', 'content': [{'type': 'refusal', 'refusal': 'refused'}]}):
        assert parse({**response, 'output': [warning, final]})['stop']
        assert parse({**response, 'output': [message('final_answer', duplicate), warning]})['stop']


def test_document_trailing_comma_preserves_values_and_rejects_ambiguous_input():
    parse = radar_case.radar_focus._load_message
    assert parse('{"a": {"quote": ",}", }, "b": []}') == {'a': {'quote': ',}'}, 'b': []}
    assert parse('{"a": [1,\n]}') == {'a': [1]}
    for invalid in ('{"a": [,]}', '{,}', '{"a": 1,,}', '{"a": 1, "a": 2,}', '{"a": [1,}'):
        with pytest.raises(ValueError):
            parse(invalid)


def test_invalid_document_keeps_previous_report_and_working_draft(env, tmp_path):
    c, pin = focused_pair(tmp_path)
    radar_case.prompt('focus', '001', 'auditor1', 'primary-model', host='magpie-documents')
    role = c / 'auditor1'
    scratch = c / 'scratch/auditor1'
    saved = {p: p.read_bytes() for p in [*role.glob('*.*'), scratch / 'submission.json']}
    for invalid in ('evidence', 'format'):
        draft = radar_case.read(role / 'submission.json')
        if invalid == 'evidence':
            draft['research']['ai']['evidence'] = [{**pin, 'sha256': '0' * 64}]
        else:
            draft['unexpected'] = True
        response = tmp_path / 'reply.json'
        radar_case.write(response, {'model': 'primary-model', 'status': 'completed', 'output': [{'type': 'message',
                         'content': [{'type': 'output_text', 'text': json.dumps(draft)}]}]})
        with pytest.raises(ValueError, match='missing or changed' if invalid == 'evidence' else 'optional execution_notes'):
            radar_case.receive_document(c, 'auditor1', response, digest(c / 'assignments/auditor1.md'))
        assert (scratch / f'response-{digest(response)}.json').read_bytes() == response.read_bytes()
        assert all(path.read_bytes() == content for path, content in saved.items())


def test_invalid_review_is_archived_without_replacing_the_review(env, tmp_path):
    c, pin = focused_pair(tmp_path)
    radar_case.seal('focus', '001')
    assignment = radar_case.prompt('focus', '001', 'reviewer', 'model-a', host='magpie-documents')
    assert 'Cite sealed sources by exact absolute path' in assignment
    key = digest(c / 'assignments/reviewer.md')
    review = {'decision': 'ACCEPT', 'basis': 'The issuer confirms both identities.', 'evidence': [pin],
              'reviewed_dimensions': list(RESEARCH_FIELDS), 'follow_ups': []}
    path = tmp_path / 'response.json'
    for invalid in (False, True):
        obj = {**review, 'follow_ups': [{'question': 'Check later releases.'}]} if invalid else {
            **review, 'evidence': [pin['path']]}
        radar_case.write(path, {'model': 'model-a', 'status': 'completed', 'output': [{'type': 'message',
                         'content': [{'type': 'output_text', 'text': json.dumps(obj)}]}]})
        if invalid:
            with pytest.raises(ValueError, match='follow_ups'):
                radar_case.receive_document(c, 'reviewer', path, key)
        else:
            radar_case.receive_document(c, 'reviewer', path, key)
    assert radar_case.read(c / 'reviewer/review.json') == review
    assert len(list((c / 'scratch/reviewer').glob('response-*.json'))) == 2


def test_document_pins_only_move_between_matching_neutral_and_owned_sources(tmp_path):
    role = tmp_path / 'auditor2'
    owned, inputs = role / 'evidence', tmp_path / 'inputs'
    owned.mkdir(parents=True)
    inputs.mkdir()
    for src, other in ((inputs, owned), (owned, inputs)):
        original = src / (src.name + '.json')
        original.write_bytes(b'primary source')
        missing = other / original.name
        pin = {'path': str(missing), 'sha256': digest(original)}
        locate = radar_case.locate_document_pins
        assert locate({'evidence': [pin]}, role)['evidence'] == [{**pin, 'path': str(original)}]
        for wrong in ({**pin, 'sha256': '0' * 64}, {**pin, 'path': str(tmp_path / 'auditor1/evidence' / original.name)}):
            assert locate(wrong, role) == wrong
        missing.write_bytes(b'changed bytes')
        assert locate(pin, role) == pin
        missing.unlink()
        original.rename(tmp_path / 'elsewhere')
        original.symlink_to(tmp_path / 'elsewhere')
        assert locate(pin, role) == pin
        original.unlink()
        (tmp_path / 'elsewhere').unlink()


def test_review_path_requires_the_sealed_bytes(env, tmp_path):
    c, pin = focused_pair(tmp_path)
    radar_case.seal('focus', '001')
    review = {'decision': 'ACCEPT', 'basis': 'The issuer confirms the identity.',
              'reviewed_dimensions': list(RESEARCH_FIELDS)}
    with pytest.raises(ValueError, match='pinned') as error:
        radar_case.review_of(c, {**review, 'evidence': [{**pin, 'sha256': pin['sha256'][1:]}]})
    assert pin['path'] in str(error.value)
    with pytest.raises(ValueError, match='intact sealed file'):
        radar_case.review_of(c, {**review, 'evidence': [str(tmp_path / 'unknown')]})
    source = Path(pin['path'])
    source.chmod(0o600)
    source.write_text('changed after sealing')
    with pytest.raises(ValueError, match='intact sealed file'):
        radar_case.review_of(c, {**review, 'evidence': [pin['path']]})
    with pytest.raises(ValueError, match='pinned'):
        radar_case.review_of(c, {'decision': 'RETURN', 'basis': 'Check the source.', 'next_question': 'Which version?',
                                 'evidence': [{'path': str(source), 'sha256': digest(source)}]})


def test_prepare_refreshes_confirmed_aliases_before_the_first_assignment(env):
    fake, prepare = env
    prepare('alias-a')
    c = radar_case.cases('pilot')[0]
    previous = radar_case.read(c / 'case.json')
    index = c / 'inputs/SOURCES.json'
    packet = radar_case.read(index)
    packet['sources'].append({'id': 'GHSA-abcd-1234-5678', 'referenced_by': [IDS['alias-a']]})
    radar_case.write(index, packet)
    original = (c / 'inputs/SOURCES.json').read_bytes()
    row = fake.rows['alias-a']
    row['revision'] += 1
    row['row']['advisory_ids'] = [IDS['alias-a'], 'CVE-2025-12345']
    assert prepare('alias-a')[0]['phase'] == 'PREPARED'
    refreshed = radar_case.read(c / 'case.json')
    assert refreshed['base']['revision'] == row['revision']
    assert refreshed['claim']['claim_id'] == previous['claim']['claim_id']
    assert next(c.glob('inputs-before-*/SOURCES.json')).read_bytes() == original
    assert {p['id'] for p in radar_case.read(c / 'inputs/SOURCES.json')['sources']} == set(row['row']['advisory_ids'])
    assert prepare('alias-a') == []
    radar_case.prompt('pilot', c.name, 'auditor1', 'model-a')
    row['row']['advisory_ids'].append('CVE-2025-23456')
    assert prepare('alias-a') == []
    assert radar_case.read(c / 'case.json')['advisory_ids'] == refreshed['advisory_ids']


def test_next_shows_issuer_links_outside_the_current_identity(env, tmp_path):
    import radar_pass
    fake, _ = env
    cve, known, new = 'CVE-2026-46482', 'GHSA-1234-5678-90ab', 'GHSA-v2h7-4jp7-j6hh'
    row = fake.rows['alias-a']['row']
    row['advisory_ids'] = [cve, known]
    ledger = tmp_path / 'export'
    ledger.write_text(json.dumps(row) + '\n')
    out = tmp_path / 'pass'
    radar_pass.freeze(out, ledger, '2026-11-29T00:00:00Z', 1)
    def opening():
        return radar_pass.next_case(out, ledger, 'leader', fetch=False)
    first = opening()
    inputs = radar_case.case_dir(first['run'], first['case']) / 'inputs'
    cna = inputs / f'00-{cve}-CNA.json'
    url = 'https://github.com/mybb/mybb/security/advisories/'
    doc = {'cveMetadata': {'cveId': cve}, 'containers': {'cna': {'references': [
        {'url': url + new}, {'url': url + known}, {'url': url + new}]}}}
    index = radar_case.read(inputs / 'SOURCES.json')
    receipt = {'id': cve, 'file': cna.name, 'retained': True}
    index['sources'].append(receipt)
    for body, expected in [(doc, {cve: [url + new]}), (dict(doc, cveMetadata={'cveId': 'CVE-2026-9999'}), {}), ([], {})]:
        radar_case.write(cna, body)
        receipt['sha256'] = digest(cna)
        radar_case.write(inputs / 'SOURCES.json', index)
        result = opening()
        assert result.get('issuer_linked_advisories', {}) == expected
        assert ('issuer link' in result['next']) == bool(expected)
        assert result['advisory_ids'] == row['advisory_ids']
    radar_case.write(cna, doc)
    assert 'issuer_linked_advisories' not in opening()


def test_next_flags_only_intact_issuer_revisions_later_than_the_cutoff(env, tmp_path):
    import radar_pass
    fake, _ = env
    row = fake.rows['alias-a']['row']
    cve, ghsa, linked = 'CVE-2026-10000', IDS['alias-a'], 'GHSA-3456-7890-abcd'
    row.update(advisory_ids=[cve, ghsa], repo='git.kernel.org/example')
    ledger = tmp_path / 'snapshot'
    ledger.write_text(json.dumps(row) + '\n')
    out = tmp_path / 'pass'
    cutoff = '2026-11-29T00:00:00Z'
    radar_pass.freeze(out, ledger, cutoff, 1)
    def opening():
        return radar_pass.next_case(out, ledger, 'leader', fetch=False)
    first = opening()
    inputs = radar_case.case_dir(first['run'], first['case']) / 'inputs'
    index = radar_case.read(inputs / 'SOURCES.json')
    after = '2026-11-28T20:00:01-04:00'
    cna = f'00-{cve}-CNA.json'
    global_ghsa = f'01-{ghsa}.json'
    referenced = f'ref-00-{linked}-repository.json'
    for name, ident, doc in [
        (cna, cve, {'cveMetadata': {'cveId': cve, 'dateUpdated': after}}),
        (global_ghsa, ghsa, {'ghsa_id': ghsa, 'updated_at': after}),
        (referenced, linked, {'ghsa_id': linked, 'updated_at': after}),
        (f'01-{ghsa}-repository.json', ghsa, {'ghsa_id': ghsa, 'updated_at': cutoff}),
    ]:
        radar_case.write(inputs / name, doc)
        index['sources'].append({'id': ident, 'file': name, 'retained': True, 'sha256': digest(inputs / name)})
    radar_case.write(inputs / 'SOURCES.json', index)
    result = opening()
    assert result['revisions_after_cutoff'] == dict.fromkeys([cna, global_ghsa, referenced], after)
    assert 'dated source' in result['next'] and result['phase'] == 'PREPARED'
    (inputs / cna).write_text('{}')
    for ident, date in [(linked, after), (ghsa, '2026-11-28T20:00:00-04:00'), (ghsa, 'unknown')]:
        radar_case.write(inputs / global_ghsa, {'ghsa_id': ident, 'updated_at': date})
        next(i for i in index['sources'] if i.get('file') == global_ghsa)['sha256'] = digest(inputs / global_ghsa)
        radar_case.write(inputs / 'SOURCES.json', index)
        assert opening()['revisions_after_cutoff'] == {referenced: after}


def test_next_refreshes_a_corrected_repository_before_assignment(env, tmp_path):
    import radar_pass
    fake, _ = env
    ledger = tmp_path / 'snapshot'
    def export():
        ledger.write_text(''.join(json.dumps(item['row']) + '\n' for item in fake.rows.values()))
    export()
    out = tmp_path / 'pass'
    radar_pass.freeze(out, ledger, '2026-11-29T00:00:00Z', 1)
    def next_case():
        return radar_pass.next_case(out, ledger, 'leader', fetch=False)
    first = next_case()
    c = radar_case.case_dir(first['run'], first['case'])
    ident = first['advisory_ids'][0]
    ghsa = c / 'inputs' / f'00-{ident}.json'
    index = c / 'inputs/SOURCES.json'
    packet = radar_case.read(index)
    for reported, url, valid in [
        (ident, 'https://github.com.example.org/openstack/keystone', False),
        ('GHSA-abcd-1234-5678', 'https://github.com/openstack/keystone', False),
        (ident, 'https://github.com/openstack/keystone', True),
    ]:
        radar_case.write(ghsa, {'ghsa_id': reported, 'source_code_location': url})
        packet['sources'][0].update(file=ghsa.name, retained=True, sha256=digest(ghsa))
        radar_case.write(index, packet)
        assert next_case().get('ghsa_source_code_locations', {}) == ({ident: url} if valid else {})
    ghsa.write_bytes(ghsa.read_bytes() + b'\n')
    assert 'ghsa_source_code_locations' not in next_case()
    original = (c / 'inputs/README.md').read_bytes()
    claim = radar_case.read(c / 'case.json')['claim']
    row = fake.rows[first['class_id']]
    row['revision'] += 1
    row['row']['repo'] = 'openstack/keystone'
    export()
    assert next_case()['phase'] == 'PREPARED'
    current = radar_case.read(c / 'case.json')
    assert current['repo'] == row['row']['repo'] and current['base']['revision'] == row['revision']
    assert current['claim']['claim_id'] == claim['claim_id']
    assert next(c.glob('inputs-before-*/README.md')).read_bytes() == original
    assert 'openstack/keystone' in (c / 'inputs/README.md').read_text()
    radar_case.prompt(first['run'], c.name, 'factcheck', 'model-a')
    assigned = radar_case.read(c / 'case.json')
    row['row']['repo'] = 'other/project'
    export()
    pending = next_case()
    assert pending['phase'] == 'NEEDS_RECHECK' and 'repository' in pending['next']
    radar_case.set_state(c, 'EXPANDED', next='Assign the second auditor.')
    assert next_case()['phase'] == 'NEEDS_RECHECK'
    assert radar_case.read(c / 'case.json') == assigned


def test_resume_reports_existing_assignments_and_leaves_validation_to_seal(env, tmp_path):
    import radar_pass
    fake, _ = env
    radar_case.write(radar_case.MODELS, {**radar_case.roster(), 'primary': ['primary-model']})
    ledger = tmp_path / 'snapshot'
    ledger.write_text(json.dumps(fake.rows['alias-a']['row']) + '\n')
    out = tmp_path / 'pass'
    radar_pass.freeze(out, ledger, '2026-11-29T00:00:00Z', 1)
    def resume():
        return radar_pass.next_case(out, ledger, 'leader', fetch=False)
    first = resume()
    run, key = first['run'], first['case']
    directory = radar_case.case_dir(run, key)
    radar_case.prompt(run, key, 'auditor1', 'primary-model')
    assert resume()['next'] == 'Prompt factcheck.'
    radar_case.prompt(run, key, 'factcheck', 'model-a')
    (directory / 'factcheck/facts.json').write_text('{}')
    assert resume()['next'] == 'Check the existing assignments for auditor1.'
    for name in radar_case.LANE_FILES:
        (directory / 'auditor1' / name).write_text('{}')
    assert resume()['next'] == radar_case.status(run)[0]['next'] == 'Run seal to validate the submitted files.'
    assert resume()['phase'] == 'PREPARED' and not (directory / 'SEAL.json').exists()
    radar_case.set_state(directory, 'SEALED', reopened=1, next='Resolve the returned question.')
    assert radar_case.status(run)[0]['next'] == 'Resolve the returned question.'
    (directory.parent / 'STOP').write_text('Stopped')
    assert radar_case.status(run)[0]['run_stopped']


def test_next_new_preserves_the_open_case_and_frozen_population(env, tmp_path):
    import radar_pass
    fake, _ = env
    ledger = tmp_path / 'snapshot'
    ledger.write_text(''.join(json.dumps(item['row']) + '\n' for item in fake.rows.values()))
    out = tmp_path / 'pass'
    radar_pass.freeze(out, ledger, '2026-11-29T00:00:00Z', 1)
    first = radar_pass.next_case(out, ledger, 'leader', fetch=False)
    second = radar_pass.next_case(out, ledger, 'leader', fetch=False, new_only=True)
    assert first['class_id'] != second['class_id']
    assert radar_pass.next_case(out, ledger, 'leader', fetch=False) == first
    done = radar_pass.next_case(out, ledger, 'leader', fetch=False, new_only=True)
    assert done['next'] == 'No available unstarted case for this leader.'
    assert done['by_state'] == {'PREPARED': 2} and done['reviewed_and_landed'] == 0
    assert fake.calls.count('get') == 2


def test_next_picks_up_new_aliases_and_keeps_assigned_packets(env, tmp_path):
    import radar_pass
    fake, _ = env
    ledger = tmp_path / 'snapshot'
    current = fake.rows['alias-a']
    def export():
        ledger.write_text(json.dumps(current['row']) + '\n')
    export()
    out = tmp_path / 'pass'
    radar_pass.freeze(out, ledger, '2026-11-29T00:00:00Z', 1)
    selected = radar_pass.next_case(out, ledger, 'leader', fetch=False)
    directory = radar_case.case_dir(selected['run'], selected['case'])
    current['row']['advisory_ids'].append('CVE-2025-12345')
    current['revision'] += 1
    export()
    assert radar_pass.next_case(out, ledger, 'leader', fetch=False)['phase'] == 'PREPARED'
    assert radar_case.read(directory / 'case.json')['advisory_ids'] == current['row']['advisory_ids']
    radar_case.prompt(selected['run'], selected['case'], 'factcheck', 'model-a')
    frozen = (directory / 'case.json').read_bytes()
    current['row']['advisory_ids'].append('CVE-2025-23456')
    current['revision'] += 1
    export()
    assert radar_pass.next_case(out, ledger, 'leader', fetch=False)['phase'] == 'NEEDS_RECHECK'
    assert (directory / 'case.json').read_bytes() == frozen
    assert radar_pass.progress(out, ledger)['by_state'] == {'NEEDS_RECHECK': 1}


def test_causal_landing_with_open_version_history(env, tmp_path):
    value = blocked('alias-a')
    value.update(verdict='AI_ROOT_CAUSE', case_summary='AI coauthored the change introducing the flaw.',
                 ai_on_bic=True, ai_marker={'state': 'PRESENT', 'sha': value['introducer_sha'],
                 'quote': 'Co-authored-by: Claude <noreply@anthropic.com>'},
                 fix_sha=None, fix_granularity='UNRESOLVED', fix_note='Repair history is outside this attribution.',
                 fix_ai_marker={'state': 'UNKNOWN'}, bic_minimality='ATOMIC')
    c, pin = focused_pair(tmp_path, value=value)
    draft = radar_case.read(c / 'auditor1/submission.json')
    work = draft['research']
    del work['fix']
    work['versions'].update(work_state='UNFINISHED', evidence_grade='UNRESOLVED',
        missing_fact='First packaged version', next_permitted_route='registry',
        routes=[{'id': 'registry', 'question': 'Which package first shipped?', 'source': 'Registry archive',
                 'evidence_type': 'publication record', 'status': 'PENDING'}])
    radar_case.write(c / 'scratch/auditor1/submission.json', draft)
    radar_case.radar_submission.render(c / 'auditor1', c / 'scratch/auditor1/submission.json')
    state = radar_case.seal('focus', '001')
    assert state['phase'] == 'EXPANDED', state
    radar_case.prompt('focus', '001', 'auditor2', 'model-b')
    path = c / 'scratch/auditor2/submission.json'
    radar_case.write(path, draft)
    radar_case.radar_submission.render(c / 'auditor2', path)
    assert radar_case.seal('focus', '001')['phase'] == 'SEALED'
    radar_case.prompt('focus', '001', 'adjudicator', 'model-strong')
    facts = c / 'factcheck/facts.json'
    resolution = {'claims': {'auditor1': 'Bound to the authoring change.', 'auditor2': 'Agrees with the parent comparison.'},
                  'observation': 'The introducing commit is credited.', 'reasoning': 'The parent lacks the behavior.',
                  'conclusion': 'The credited change introduced the flaw.', 'evidence': [pin]}
    path = c / 'scratch/adjudicator/submission.json'
    radar_case.write(path, {**draft, 'decision': {'status': 'ACCEPTED', 'basis': value['case_summary'],
        'reviewed_dimensions': [*radar_case.CAUSAL_DIMENSIONS, 'residual'],
        'resolutions': {k: resolution for k in ('bic', 'ai', 'residual', 'input_quality')},
        'evidence': [pin, {'path': str(facts), 'sha256': digest(facts)}], 'next_question': None}})
    radar_case.radar_submission.render(c / 'adjudicator', path)
    gate = radar_case.check('focus', '001', dry_run=True)
    assert gate['outcome'] == 'ACCEPTED', gate
    assert radar_case.check('focus', '001')['phase'] == 'CHECKED'
    radar_case.prompt('focus', '001', 'reviewer', 'model-strong')
    radar_case.write(c / 'reviewer/review.json', {'decision': 'ACCEPT', 'basis': value['case_summary'],
                                                 'evidence': [pin], 'follow_ups': ['Check first packaged version.']})
    assert radar_case.land('focus')[0]['phase'] == 'LANDED'


def test_pass_counts_a_verified_successor_at_its_current_verdict(env, tmp_path):
    import radar_pass
    fake, prepare = env
    prepare('alias-a')
    first = checked('001', record('alias-a'))
    review(first)
    assert radar_case.land('pilot')[0]['phase'] == 'LANDED'
    old_info, old_state = radar_case.read(first / 'case.json'), radar_case.state_of(first)

    radar_case.prepare('revision', tmp_path / 'manifest.txt', 'leader', old_info['cutoff'], fetch=False, auditors=2)
    second = radar_case.case_dir('revision', '001')
    value = blocked('alias-a')
    for lane, model in [('auditor1', 'model-a'), ('auditor2', 'model-b')]:
        radar_case.prompt('revision', '001', lane, model)
        deliver(second / lane, value)
    radar_case.seal('revision', '001')
    radar_case.prompt('revision', '001', 'adjudicator', 'model-strong')
    adjudicate(second, value, status='BLOCKED', next_question='Who authored the change?')
    path = second / 'adjudicator/research.json'
    data = radar_case.read(path)
    ai = data['research']['ai']
    ai.update(evidence_grade='UNRESOLVED', missing_fact='Unknown author', routes=[{
        'id': 'authorship', 'question': 'Who authored it?', 'source': 'Publisher history',
        'evidence_type': 'commit', 'status': 'EXHAUSTED', 'observation': 'No recoverable member.',
        'evidence': ai['evidence']}])
    radar_case.write(path, data)
    assert radar_case.check('revision', '001')['phase'] == 'CHECKED'
    radar_case.prompt('revision', '001', 'reviewer', 'model-strong')
    review(second)
    assert radar_case.land('revision')[0]['phase'] == 'LANDED'
    current = fake.rows['alias-a']['row']
    assert radar_pass.successor_state(first, old_info, old_state, current, radar_pass.landed_successors()) == 'VERIFIED_BLOCKED'
    info = radar_case.read(second / 'case.json')
    info['base']['row_sha256'] = '0' * 64
    radar_case.write(second / 'case.json', info)
    assert radar_pass.successor_state(first, old_info, old_state, current, radar_pass.landed_successors()) == 'NEEDS_RECHECK'
