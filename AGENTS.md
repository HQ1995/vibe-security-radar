# Vibe Security Radar

Public catalog of published vulnerabilities where AI-assisted changes played a causal role
(https://vibesecradar.com/). Every case answers cause, impact, history, and AI role from primary evidence.

## Non-mechanical boundaries

- Defensive analysis only: reproduce only in isolated scratch checkouts; never contact deployed
  third-party systems or build working payloads. A safety refusal stops the work—record it and ask
  the user; never reroute or rephrase around it.
- Never hand-edit generated files (`artifacts/ledger.jsonl`, `web/src/generated/research-data.json`).
- Pushing `main` deploys via Cloudflare Pages; never push without explicit user authorization.
- Execution, research acceptance, ledger landing, and publication are separate states.
- When asked to continue reviewing, run `.venv/bin/python scripts/radar_pass.py next`.

## Executable contracts

Run `pytest`, `scripts/repo_lint.py`, `scripts/site_preflight.py`, `scripts/audit_envelope.py`,
`scripts/audit_record_gates.py --schema`, and `scripts/audit_reduction_gate.py --schema` for
all schemas, vocabularies, copy rules, and offline checks.
