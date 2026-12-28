# Vibe Security Radar

A [Georgia Tech SSLab](https://gts3.org/) catalog of public vulnerabilities whose root cause traces to AI-written code.

**https://vibesecradar.com/**

We start from disclosed GHSA and CVE advisories, not from a scan of every AI commit. A finding is published only when we can show three things on the same attack path: the AI-assisted change, the vulnerable behavior, and the fix that closed it. Cursor, Copilot, Claude Code, Codex, and similar tools all appear; the catalog is about the code they left behind, not a ranking of tools.

Browse the [current catalog](https://vibesecradar.com/) for cases and statistics. The catalog is a lower bound, not a census of every AI bug. Many AI-assisted changes never become a public advisory, and some that do leave a history we cannot recover.

## How a case gets in

1. **Match the advisory.** Confirm the GHSA or CVE, the repository, the package, and the actual vulnerability — not a neighboring bug in the same project.
2. **Locate the AI-assisted change.** Bind an AI authorship signal (commit trailer, co-author, agent transcript, or equivalent first-party disclosure) to the exact commit and the code hunk that matters.
3. **Prove cause and fix.** Compare the parent revision, the AI-assisted change, and the minimum security fix on the same attack path, verifying causal necessity against counterfactual revisions. An AI marker on a nearby commit is not enough.
4. **Confirm the release.** Record the vulnerable and fixed versions when the advisory states them, and fold true duplicates so one vulnerability is one finding.

What counts: AI introduced the flaw, exposed the vulnerable path, or left a security fix incomplete.

What does not: an AI marker, git blame, or model verdict on its own. We also do not claim that AI is riskier than human code. This dataset is not a rate comparison.

The longer writeup is on the site: [How we verify](https://vibesecradar.com/about/).

## Repository layout and helper scripts

This repository hosts the public web frontend (`web/`), the compiled primary-evidence dataset (`web/src/generated/research-data.json`), and zero-dependency Python 3 verification and inspection helpers (`scripts/`):

```bash
# Summarize dataset counts, AI tools, root causes, and SHA-256 digest
python3 scripts/catalog_tool.py summary

# Inspect any finding by CVE or GHSA ID (or alias)
python3 scripts/catalog_tool.py show CVE-2025-4143

# Compare two research-data.json snapshots (added, removed, rekeyed, modified)
python3 scripts/catalog_tool.py diff old-research-data.json web/src/generated/research-data.json

# Export findings.csv offline (identical to https://vibesecradar.com/data/findings.csv)
python3 scripts/catalog_tool.py export-csv --out findings.csv

# Run offline schema, prose, diff-hunk, and commit-witness preflight gates
python3 scripts/site_preflight.py
PYTHONPATH=scripts python3 scripts/tests/test_public_site_contract.py

# Optional online checks (verify GitHub commit objects and advisory links live)
python3 scripts/site_preflight.py --verify-fix-objects-live
python3 scripts/check_advisory_links.py
```

### Local web development

```bash
cd web
npm ci
npm run dev      # http://localhost:3000
npm run build    # Runs preflight, Next.js static export (web/out), and contract + Vitest suites
```

## Contact

A case looks wrong, or we missed one: [open an issue](https://github.com/HQ1995/vibe-security-radar/issues) or email hanqing@gatech.edu.

## License

MIT
