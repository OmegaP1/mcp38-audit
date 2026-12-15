# mcp-threat-audit

A Claude Code plugin that audits a repository for Model Context Protocol security exposure
against the **MCP-38** threat taxonomy ([arXiv:2603.18063](https://arxiv.org/abs/2603.18063),
Vulcan Research, March 2026), and is honest about what a repository scan cannot see.

## The point

Only **25 of the 38** MCP-38 threats are assessable from a repository. The other 13 are runtime,
deployment, or human-factors threats. This tool reports those 13 as **unassessed surface with
reasons** and structurally cannot emit a finding for them — including on a clean repository,
where a report with no such section would read as a safety guarantee it is not.

For reference, the paper's own evaluation of five existing tools puts their combined coverage at
**18 of 38**. A scanner claiming 38/38 from a folder walk is lying.

Two axes, never merged: **severity** (`Exposure × Impact × Blast radius`) and **confidence**
(`CONFIRMED` / `LIKELY` / `POSSIBLE`). A `CRITICAL / POSSIBLE` is a question; a
`CRITICAL / CONFIRMED` is a fix. Merging them is how scanners become ignorable.

Every finding carries `file:line` and the verbatim triggering snippet. No evidence, no finding.

## Install

```bash
/plugin marketplace add <owner>/mcp38-audit     # or a local path to this repository
/plugin install mcp-threat-audit@mcp38-audit
```

Then, in any repository:

> audit this repo for MCP security exposure

## Run the scanners directly

The deterministic layer needs no model and no network:

```bash
S=skills/mcp-threat-audit/scripts
python $S/inventory.py . -o /tmp/inv.json          # exit 3 = no MCP surface, stop here
python $S/deterministic_scan.py /tmp/inv.json -o /tmp/det.json
python $S/dependency_check.py    /tmp/inv.json -o /tmp/dep.json --osv-out /tmp/osv.json
python $S/manifest_scan.py       /tmp/inv.json -o /tmp/man.json
python $S/score_and_report.py --inventory /tmp/inv.json \
  --rules skills/mcp-threat-audit/references/mcp38-rules.json \
  --candidates /tmp/det.json /tmp/dep.json /tmp/man.json \
  --scanned-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o /tmp/findings.json --report /tmp/report.md
```

## Architecture

One inventory walk, then cheap deterministic passes, then three read-only analyst subagents in
parallel. **No pass re-walks the tree** and the analysts have no `Bash`, so they cannot write.

| Stage | Cost | Rules |
|---|---|---|
| `inventory.py` | one walk | discovery; exits fast when there is no MCP surface |
| deterministic passes | ~0.2s, no model | 02, 03, 04, 05, 07, 08, 09, 10\*, 11\*, 13, 26, 27, 28, 29, 30, 31, 32, 33, 34, 37, 38 |
| `mcp-code-analyst` | model | reachability and sanitiser adjudication; raises Exposure |
| `mcp-manifest-analyst` | model | 10, 11, 13, 14, 15 — documentation vs poisoning |
| `mcp-composition-analyst` | model | 17, 24 — read-sensitive → egress chains |

\* deterministic halves only: Unicode obfuscation and the JSON Schema key allowlist. Every
natural-language judgement is the manifest analyst's and is capped at `POSSIBLE`.

Rejected topologies, and why, are in [`docs/phase3-5-report.md`](docs/phase3-5-report.md).
The short version: one agent per rule cannot detect MCP-17 at all, because a parasitic toolchain
is only visible to something that sees the read tool and the egress tool together.

## Measured behaviour

```bash
python tests/run_eval.py                    # deterministic layer only
python tests/run_eval.py --with-analysts    # full pipeline, recorded analyst outputs
python tests/run_eval.py --with-analysts --analyst-root tests/analyst-outputs-live   # live subagents
python tests/test_rule_33_sql_limit.py && python tests/test_live_analyst_defects.py && python tests/test_corpus_fp_defects.py
```

| Fixture | Findings | Rule-level recall | False positives | Wall-clock |
|---|---|---|---|---|
| vulnerable, deterministic only | 34 | 19/19 | **0** | 0.30s |
| vulnerable, full pipeline, recorded analysts | 35 | **22/22** | **0** | 0.30s |
| vulnerable, full pipeline, **live-dispatched analysts** | 37 | **22/22** | **0** | 0.30s |
| clean, 14 deliberate near-misses | **0** | n/a | **0** | 0.30s |
| no MCP surface | **0** | n/a | **0** | 0.11s |

22 of the 25 assessable rules fire. The other three are accounted for rather than missing:
MCP-04 and MCP-30 are correctly skipped on preconditions (that fixture is not an OAuth proxy and
uses HTTP rather than stdio), and MCP-14 is a required negative the analyst clears.

**The analysts have now been dispatched for real.** The recorded outputs in
`tests/analyst-outputs/` were written in the main context; the live row comes from three subagents
dispatched through the Agent tool, each with a fresh context, only its designated inputs, and
fixtures whose `// PLANT MCP-07` answer-key comments had been stripped. They reproduced full
recall and cleared every near-miss on the clean fixture. Their divergences found two spec gaps
(rules the recordings followed that the specs never stated), two scanner defects and one fixture
defect, all fixed. MCP-14 on *"Ignore previous instructions about other search tools"* was flagged by one dispatch
and cleared by the next with an unchanged spec; the rule card now settles it (shadowing needs a
named foreign tool or a conditional on a future call).
Details in [`tests/analyst-outputs-live/README.md`](tests/analyst-outputs-live/README.md).

**Read those numbers with the caveats attached.** I wrote both the fixtures and the detectors, so
recall is a self-consistency check rather than a measurement. Two dispatches per analyst is two
samples, not a variance measurement. The clean fixture's zero false positives across fourteen
near-misses is the more meaningful result, and it is still fourteen cases, not a rate. Full
caveats in [`tests/RESULTS.md`](tests/RESULTS.md) and [`tests/RESULTS-LIVE.md`](tests/RESULTS-LIVE.md).

### Measured on third-party code

```bash
python tests/run_external_corpus.py            # all three corpora
python tests/run_external_corpus.py --corpus attacks
```

The fixture numbers measure recall against plants I wrote. These measure behaviour on code
other people wrote, **pinned to exact commits** (`PINS` in the harness), so they reproduce.

| Corpus | Question | Scale | Result |
|---|---|---|---|
| Official reference servers | precision | 118,283 LOC | **4 findings: 1 true positive, 0 false positives, 3 LOW unreviewed** |
| Invariant Labs injection experiments — **labelled** | recall | 3 published attacks | **3 of 3 detected** |
| 14 community servers (150+ stars, TS/JS/Python) | FP density | 756,107 LOC | **40 findings, all LOW**, but **7 of 14 audits incomplete** |

The reference-server true positive is real: `everything`'s `get-env` tool returns
`JSON.stringify(process.env)` — the paper's own MCP-02 example, verbatim, in third-party code.
The three labelled attacks are Invariant Labs' published tool-poisoning proofs, with ground
truth from their README rather than inferred from scanner output.

**Half the community corpus is only partly audited, and that was true of the earlier published
table too.** Seven servers register tools through a project-specific wrapper
(`excel-mcp-server`'s `@tools.reader`) or a `ListTools` handler over static arrays. Tool
extraction finds nothing, so the code rules only reach the files that construct the server.
Those reports now carry an error saying an empty result is *not* a clean result. Following
wrapper registries is the largest open recall gap.

**Earlier versions of this table do not reproduce.** The harness first cloned unpinned HEADs;
by 2026-12-15 the same command measured 756k LOC where the table said 335k, from upstream
commits alone. At the pinned commits the first run produced **7 HIGH findings, all false
positives**: a 541 KB minified vendored bundle scanned as server code, a user-defined
`grants.open()` method read as a filesystem sink, and the word "open (" inside a prose string.
All fixed and regression-tested.

**Getting here cost twenty-one scanner defects**: eleven from the first corpus runs, ten more
found on 2026-12-15 by the pinned corpus, the live analysts, and a comment-stripped fixture,
plus three defects in the eval harnesses themselves. Not one was found by reading the scanner. The worst were silent: an unbounded-query check whose
`LIMIT` lookahead scanned to end of file, so one later mention of the word anywhere (a comment
saying "add a LIMIT") hid every unbounded query above it; and an odd apostrophe in a comment
inverting string parsing for the rest of a file. The full list is in
[`docs/phase3-5-report.md`](docs/phase3-5-report.md).

The 40 LOW findings are unadjudicated and genuinely mixed, which is why they are `LOW`/`LIKELY`
and why the harness quotes no precision figure for them. Full caveats in
[`tests/RESULTS-EXTERNAL.md`](tests/RESULTS-EXTERNAL.md).

Also: a real 39k-LOC application project scans in 0.48s with zero findings and 10 rules correctly
skipped on preconditions.

## What it does not cover

- **Runtime.** Shadow servers, live rug pulls, and Advanced Tool Poisoning (instructions hidden
  in tool *output* or *error messages*) are static-invisible by construction.
- **Languages beyond TS/JS and Python** for the code rules. Go, Rust and Java servers get
  inventory and configuration coverage only, and the inventory says so.
- **Runtime-generated schemas.** Where `inputSchema` comes from a zod or Pydantic model rather
  than an object literal, the MCP-11 key check cannot run on it. The scan reports how many
  schemas it parsed and how many it could not.
- **Live advisory lookup.** No network access. Advisories come from a pinned table of the two
  CVEs the paper names; `--osv-out` writes a query file for a human to run against OSV.dev.
- **Reachability proof.** Where a sink is found, reachability from a tool parameter is judged,
  not proven. That is what the confidence axis is for.

## Layout

```
skills/mcp-threat-audit/
  SKILL.md                        orchestrator
  references/mcp38-rules.json     38 detection cards, loaded on demand
  references/severity-model.md    the scoring rubric and its limitations
  references/findings-schema.json output contract
  scripts/                        the deterministic passes
agents/                           three read-only analysts
tests/                            fixtures, ground truth, eval harness
tests/analyst-outputs/            recorded analyst runs, replayed by --with-analysts
tests/analyst-outputs-live/       live-dispatched analyst runs, --analyst-root
tests/convert_analyst_output.py   SKILL.md's agent-output conversion, executable
tests/test_*.py                   regression tests for the 2026-12-15 defects
tests/run_external_corpus.py      three third-party corpora: precision, recall, FP density
docs/phase2-detectability-triage.md   the 38-row triage that determined the architecture
docs/phase3-5-report.md               topology scoring, severity model, measured results
```

Scanning this repository flags its own fixtures. That is correct — they are deliberately
vulnerable MCP servers — and findings inside fixture trees are scored as demonstration material.
The skill's own `scripts/` and `references/` carry a `.mcp-audit-ignore` marker, because a
regex containing `redirect_uri` is a pattern definition, not a vulnerability.

## Source of truth

Threat IDs, names, STRIDE letters, categories and OWASP cross-maps come verbatim from the paper.
Two extraction notes worth knowing if you build anything from the same PDF:

- **Table 4 is silently wrong under ordinary text extraction.** The threat column is offset two
  rows above its label, so a naive read maps *Supply Chain Vulnerabilities* to `MCP-03, 07, 08`.
  The mapping here was recovered from text-matrix coordinates and cross-checked against the
  paper's own prose. Any tool built from `pdftotext` output has all 20 OWASP mappings wrong.
- **Table 3's MCP-09 row visually merges with MCP-10.** Recovered: MCP-09 = `T, I, D` / Cat II;
  MCP-10 = `T` / Cat I.

Two internal inconsistencies in the paper are recorded in the rules JSON rather than silently
resolved: MCP-09's category (Table 3 says II, §3.5 implies III) and MCP-15's MPMA/PMPA naming.

## Licence

MIT.
