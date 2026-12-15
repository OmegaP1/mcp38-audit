# mcp-threat-audit

mcp-threat-audit is a Claude Code plugin that checks a repository for Model Context Protocol (MCP)
security exposure. It works from the MCP-38 threat taxonomy
([arXiv:2603.18063](https://arxiv.org/abs/2603.18063), Vulcan Research, March 2026), and its
reports say plainly which threats a repository scan cannot see.

![A grid of the 38 MCP-38 threats: 25 assessable from a repository, 13 reported as unassessed](docs/images/mcp38-coverage.png)

## What a repository scan can assess

A scan of the repository can assess 25 of the 38 MCP-38 threats. The other 13 are runtime,
deployment or human-factors threats. The report lists those 13 as unassessed surface, each with
its reason, and the code has no path that emits a finding for them. The list appears on a clean
repository too, because a report without it would read as a safety guarantee it cannot give.

For comparison, the paper evaluated five existing tools and found that together they cover 18 of
the 38 threats. A scanner that claims 38 of 38 from a folder walk is overstating what it can see.

Each finding has two ratings that are never merged into one score. Severity is
`Exposure × Impact × Blast radius`. Confidence is `CONFIRMED`, `LIKELY` or `POSSIBLE`. A
`CRITICAL / POSSIBLE` finding is a question to investigate, and a `CRITICAL / CONFIRMED` finding is
a fix to make. Scanners that blend the two end up being ignored.

Each finding also carries `file:line` and the verbatim snippet that triggered it. If there is no
evidence, there is no finding.

## Install

```bash
/plugin marketplace add OmegaP1/mcp38-audit     # or a local path to this repository
/plugin install mcp-threat-audit@mcp38-audit
```

Then, in any repository, ask Claude:

> audit this repo for MCP security exposure

The scanner scripts need Python 3.10 or newer and have no third-party dependencies.

## Run the scanners directly

The deterministic layer needs no model and no network access. The commands below use `python3`;
where that is not on the PATH (common on Windows), run them with `python`.

```bash
S=skills/mcp-threat-audit/scripts
python3 $S/inventory.py . -o /tmp/inv.json          # exit 3 = no MCP surface, stop here
python3 $S/deterministic_scan.py /tmp/inv.json -o /tmp/det.json
python3 $S/dependency_check.py    /tmp/inv.json -o /tmp/dep.json --osv-out /tmp/osv.json
python3 $S/manifest_scan.py       /tmp/inv.json -o /tmp/man.json
python3 $S/score_and_report.py --inventory /tmp/inv.json \
  --rules skills/mcp-threat-audit/references/mcp38-rules.json \
  --candidates /tmp/det.json /tmp/dep.json /tmp/man.json \
  --scanned-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o /tmp/findings.json --report /tmp/report.md
```

## Architecture

The plugin walks the repository once to build an inventory, runs cheap deterministic passes over
that inventory, and then runs three read-only analyst subagents in parallel. No pass walks the tree
a second time. The analysts have no `Bash` tool, so they cannot write anything.

| Stage | Cost | Rules |
|---|---|---|
| `inventory.py` | one walk | discovery; exits fast when there is no MCP surface |
| deterministic passes | ~0.2s, no model | 02, 03, 04, 05, 07, 08, 09, 10\*, 11\*, 13, 26, 27, 28, 29, 30, 31, 32, 33, 34, 37, 38 |
| `mcp-code-analyst` | model | reachability and sanitiser adjudication; raises Exposure |
| `mcp-manifest-analyst` | model | 10, 11, 13, 14, 15: documentation vs poisoning |
| `mcp-composition-analyst` | model | 17, 24: chains from a sensitive read to an egress tool |

\* For these two rules the deterministic passes cover only the mechanical half: Unicode
obfuscation and the JSON Schema key allowlist. Every natural-language judgement belongs to the
manifest analyst and is capped at `POSSIBLE`.

[`docs/phase3-5-report.md`](docs/phase3-5-report.md) describes the topologies that were rejected
and why. The deciding argument was MCP-17: one agent per rule cannot detect it at all, because a
parasitic toolchain is only visible to something that sees the read tool and the egress tool
together.

## Measured behaviour

```bash
python3 tests/run_eval.py                    # deterministic layer only
python3 tests/run_eval.py --with-analysts    # full pipeline, recorded analyst outputs
python3 tests/run_eval.py --with-analysts --analyst-root tests/analyst-outputs-live   # live subagents
python3 tests/test_rule_33_sql_limit.py && python3 tests/test_live_analyst_defects.py && python3 tests/test_corpus_fp_defects.py
```

| Fixture | Findings | Rule-level recall | False positives | Wall-clock |
|---|---|---|---|---|
| vulnerable, deterministic only | 34 | 19/19 | 0 | 0.30s |
| vulnerable, full pipeline, recorded analysts | 35 | 22/22 | 0 | 0.30s |
| vulnerable, full pipeline, live-dispatched analysts | 37 | 22/22 | 0 | 0.30s |
| clean, 14 deliberate near-misses | 0 | n/a | 0 | 0.30s |
| no MCP surface | 0 | n/a | 0 | 0.11s |

On the vulnerable fixture, 22 of the 25 assessable rules fire. The remaining three are accounted
for. MCP-04 and MCP-30 are skipped because their preconditions do not hold (the fixture is not an
OAuth proxy, and it uses HTTP rather than stdio). MCP-14 is a required negative, and the analyst
clears it.

The analysts have also been dispatched for real. The recorded outputs in `tests/analyst-outputs/`
were written in the main context. The live row comes from three subagents dispatched through the
Agent tool, each with a fresh context and only its designated inputs, run against fixtures whose
`// PLANT MCP-07` answer-key comments had been stripped. They reproduced full recall and cleared
every near-miss on the clean fixture. Where they disagreed with the recordings, the differences
exposed two spec gaps (rules the recordings followed that the specs never stated), two scanner
defects and one fixture defect. All of them are fixed. One dispatch flagged MCP-14 on *"Ignore
previous instructions about other search tools"* and the next cleared it with the spec unchanged,
so the rule card now settles the case: shadowing needs a named foreign tool or a condition on a
future call. Details are in
[`tests/analyst-outputs-live/README.md`](tests/analyst-outputs-live/README.md).

These numbers come with caveats. I wrote both the fixtures and the detectors, so recall here is a
self-consistency check rather than a measurement. Two dispatches per analyst are two samples, not a
measure of variance. Zero false positives across the clean fixture's fourteen near-misses is the
more meaningful result, and it is still fourteen cases, not a rate. The full caveats are in
[`tests/RESULTS.md`](tests/RESULTS.md) and [`tests/RESULTS-LIVE.md`](tests/RESULTS-LIVE.md).

### Measured on third-party code

```bash
python3 tests/run_external_corpus.py            # all three corpora
python3 tests/run_external_corpus.py --corpus attacks
```

The fixture numbers measure recall against plants I wrote. The corpus runs measure behaviour on
code other people wrote, pinned to exact commits (`PINS` in the harness) so the results reproduce.

| Corpus | Question | Scale | Result |
|---|---|---|---|
| Official reference servers | precision | 118,283 LOC | 4 findings: 1 true positive, 0 false positives, 3 LOW unreviewed |
| Invariant Labs injection experiments (labelled) | recall | 3 published attacks | 3 of 3 detected |
| 14 community servers (150+ stars, TS/JS/Python) | FP density | 756,107 LOC | 40 findings, all LOW, but 7 of 14 audits incomplete |

The reference-server true positive is real. The `get-env` tool in `everything` returns
`JSON.stringify(process.env)`, which is the paper's own MCP-02 example, verbatim, in third-party
code. The three labelled attacks are Invariant Labs' published tool-poisoning proofs, with ground
truth taken from their README rather than inferred from scanner output.

Half the community corpus is only partly audited, and the earlier published table had the same
problem. Seven servers register tools through a project-specific wrapper (`excel-mcp-server`'s
`@tools.reader`) or through a `ListTools` handler over static arrays. Tool extraction finds nothing
in them, so the code rules only reach the files that construct the server. Those reports now carry
an error stating that an empty result is not a clean result. Following wrapper registries is the
largest open gap in recall.

Earlier versions of this table do not reproduce. The harness originally cloned unpinned HEADs, and
by 2026-12-15 the same command measured 756k LOC where the table said 335k, from upstream commits
alone. The first run at the pinned commits produced 7 HIGH findings, all false positives: a 541 KB
minified vendored bundle scanned as server code, a user-defined `grants.open()` method read as a
filesystem sink, and the text "open (" inside a prose string. All of them are fixed and covered by
regression tests.

Getting to these numbers meant fixing twenty-one scanner defects: eleven from the first corpus
runs, and ten more found on 2026-12-15 by the pinned corpus, the live analysts and a
comment-stripped fixture. The eval harnesses had three defects of their own. None of them was found
by reading the scanner. The worst ones failed silently. The unbounded-query check used a `LIMIT`
lookahead that scanned to the end of the file, so a single later mention of the word (a comment
saying "add a LIMIT") hid every unbounded query above it. In another case, one odd apostrophe in a
comment inverted string parsing for the rest of the file. The full list is in
[`docs/phase3-5-report.md`](docs/phase3-5-report.md).

The 40 LOW findings have not been adjudicated and are genuinely mixed. That is why they are rated
`LOW`/`LIKELY`, and why the harness quotes no precision figure for them. The full caveats are in
[`tests/RESULTS-EXTERNAL.md`](tests/RESULTS-EXTERNAL.md).

A real 39k-LOC application project scans in 0.48s with zero findings, and 10 rules are correctly
skipped on preconditions.

## What it does not cover

- It cannot see runtime behaviour. Shadow servers, live rug pulls and Advanced Tool Poisoning
  (instructions hidden in tool *output* or *error messages*) are invisible to static analysis by
  construction.
- The code rules cover TS/JS and Python only. Go, Rust and Java servers get inventory and
  configuration coverage, and the inventory says so.
- It cannot check runtime-generated schemas. Where `inputSchema` comes from a zod or Pydantic model
  instead of an object literal, the MCP-11 key check cannot run on it. The scan reports how many
  schemas it parsed and how many it could not.
- It does no live advisory lookup and makes no network calls. Advisories come from a pinned table
  of the two CVEs the paper names, and `--osv-out` writes a query file for a person to run against
  OSV.dev.
- It does not prove reachability. When it finds a sink, it judges whether a tool parameter can reach
  it, and the confidence axis records how sure that judgement is.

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

Scanning this repository flags its own fixtures. They are deliberately vulnerable MCP servers, so
that is the correct result, and findings inside fixture trees are scored as demonstration material.
The skill's own `scripts/` and `references/` carry a `.mcp-audit-ignore` marker, because a regex
containing `redirect_uri` is a pattern definition, not a vulnerability.

## Source of truth

Threat IDs, names, STRIDE letters, categories and OWASP cross-maps are taken verbatim from the
paper. If you build anything from the same PDF, two extraction problems are worth knowing about:

- Table 4 comes out wrong under ordinary text extraction, with no sign that anything failed. The
  threat column is offset two rows above its label, so a naive read maps *Supply Chain
  Vulnerabilities* to `MCP-03, 07, 08`. The mapping here was recovered from text-matrix coordinates
  and cross-checked against the paper's own prose. Any tool built from `pdftotext` output has all
  20 OWASP mappings wrong.
- In Table 3, the MCP-09 row visually merges with MCP-10. The recovered values are MCP-09 =
  `T, I, D` / Cat II and MCP-10 = `T` / Cat I.

The paper also has two internal inconsistencies, and the rules JSON records both instead of
resolving them silently: MCP-09's category (Table 3 says II, §3.5 implies III) and the MPMA/PMPA
naming for MCP-15.

## Licence

MIT.
