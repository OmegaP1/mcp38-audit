---
name: mcp-threat-audit
description: Audits a repository for Model Context Protocol security exposure and returns a severity-ranked, evidence-backed report. Use when auditing an MCP server implementation, reviewing tool manifests or an inputSchema before publishing a server, checking a repository before connecting it to an agent, investigating whether a .mcp.json or claude_desktop_config.json is safe, assessing tool descriptions for poisoning or hidden instructions, or asking which MCP threats apply to a codebase. Also use when someone asks about MCP-38, tool poisoning, prompt-injection exposure through tools, parasitic toolchains, or whether an agent's tool set can exfiltrate data — even if they do not name a taxonomy or say "audit".
when_to_use: Trigger on requests like "audit this MCP server", "is this .mcp.json safe", "review my tool manifests before I publish", "check this repo before I connect it to Claude", "what MCP threats apply here", "can these tools leak data", "scan for tool poisoning", "MCP security review", "check my MCP config for vulnerabilities".
allowed-tools: Bash(python3 "${CLAUDE_PLUGIN_ROOT}/skills/mcp-threat-audit/scripts/"*), Bash(python "${CLAUDE_PLUGIN_ROOT}/skills/mcp-threat-audit/scripts/"*), Read, Grep, Glob
license: MIT
metadata:
  taxonomy: "MCP-38 v1.0 (arXiv:2603.18063)"
  rules_version: "1.0.0"
  severity_model_version: "1.0.0"
  assessable_rules: 25
  unassessable_rules: 13
---

# MCP-38 repository audit

Audit a repository against the 38 threats of the MCP-38 taxonomy, and report honestly on
which of them a repository scan can and cannot answer.

**The one thing that matters most about this skill:** only **25 of the 38** threats are
assessable from a repository. The other 13 are runtime, deployment, or human-factors threats
and they are reported as *unassessed surface* with reasons — never as findings. A scan that
claims 38/38 coverage from a folder walk is lying. Do not become that scan.

## Run order

Every pass reads the inventory produced by step 1. **No pass re-walks the tree.**
The scripts need **Python 3.10+** and nothing else: no packages, no network. Commands below use
`python3`; where that is not on the PATH (typically Windows), run the same commands with `python`.
`${CLAUDE_PLUGIN_ROOT}` is the plugin root; write intermediates to a scratch directory.

```bash
S="${CLAUDE_PLUGIN_ROOT}/skills/mcp-threat-audit/scripts"
R="${CLAUDE_PLUGIN_ROOT}/skills/mcp-threat-audit/references"
W="$(mktemp -d)"

python3 "$S/inventory.py" . -o "$W/inventory.json"   # exit 3 == no MCP surface
```

**If `inventory.py` exits 3, stop.** Run `score_and_report.py` with no candidate files to
produce the "no MCP surface" report, tell the user in one or two sentences that the repository
has no MCP surface and that nothing was audited, and finish. Do not audit anyway. Do not
speculate about what an MCP server here might look like. An exit-3 report takes seconds and
that is the correct outcome.

Otherwise run the three deterministic passes — they are cheap, they need no model, and they
produce the highest-confidence findings:

```bash
python3 "$S/deterministic_scan.py" "$W/inventory.json" -o "$W/det.json"
python3 "$S/dependency_check.py"    "$W/inventory.json" -o "$W/dep.json" --osv-out "$W/osv-query.json"
python3 "$S/manifest_scan.py"       "$W/inventory.json" -o "$W/man.json"
```

Then dispatch the analysts. Send all three in **one message** so they run concurrently, and
give each one only the paths it needs:

| Subagent | Gets | Decides |
|---|---|---|
| `mcp-code-analyst` | `inventory.json`, `det.json`, rules | Whether each `adjudicate` candidate's sink is reachable from a tool parameter and whether a sanitiser guards it. Raises Exposure to 3 where an untrusted-ingest tool exists. |
| `mcp-manifest-analyst` | `man.json` (its `strings_for_semantic_review`), `inventory.json`, rules | Whether manifest text is documentation or poisoning. MCP-10/11/13/14/15. |
| `mcp-composition-analyst` | `inventory.json`, all candidate files, rules | Capability-classifies every tool and finds read-sensitive → egress compositions. MCP-17/24. |

Write each agent's returned JSON to `$W/agent-<name>.json`, then score:

```bash
python3 "$S/score_and_report.py" \
  --inventory "$W/inventory.json" --rules "$R/mcp38-rules.json" \
  --candidates "$W/det.json" "$W/man.json" "$W/dep.json" "$W"/agent-*.json \
  --scanned-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o "$W/findings.json" --report "$W/report.md"
```

The agents return adjudications and assessments rather than scored findings. Convert each
`confirm`/`flag` entry into a candidate object (`rule_id`, `file`, `line`, `evidence`, `why`,
`fix`, `scoring`, `confidence_hint`, `detector`, `false_positive_check`) before writing the
file. **Drop every `drop`/`clear` entry** — a dropped candidate must not survive into the
report by another route.

Then read `report.md` and present it. Do not paste the whole file: lead with the findings that
matter, and say plainly what was not assessed.

## Non-negotiables

These exist because they are the difference between a useful audit and an ignorable one.

**No evidence, no finding.** Every finding carries `file:line` and the verbatim triggering
snippet. If you cannot quote it, you do not have it.

**Bucket C and D rules never produce findings.** MCP-01, 06, 12, 16, 18, 19, 20, 21, 22, 23, 25,
35, 36 are posture questions and checklist items. `score_and_report.py` enforces this and will
drop such a candidate, but do not generate one — if an analyst hands you evidence for one, it
belongs in the notes.

**Severity and confidence never merge.** `CRITICAL / POSSIBLE` and `CRITICAL / CONFIRMED`
demand different responses from the reader. See `references/severity-model.md` for the
arithmetic; it is applied by the script, not by you. Do not assign a band by eye.

**Report the unassessed surface even when the repository is clean.** Especially then. A clean
report with no "Not assessed" section reads as a safety guarantee, which it is not.

**Do not claim coverage you have not measured.** The paper's own evaluation of five existing
tools puts their combined union at 18/38. This skill addresses 25 and its measured behaviour on
the bundled fixtures is in `tests/RESULTS.md`. Cite that, not an aspiration.

**Prefer the deterministic passes.** They cost nothing and they are the only route to
`CONFIRMED`. Reserve model reasoning for the semantic bucket, where it is the only option.

## Reading the results

- `severity_clamped: true` means the arithmetic produced a higher band and the rule's ceiling
  pulled it down. Ceilings clamp; they never promote.
- A finding tagged with two rule IDs (`MCP-17`+`MCP-24`, `MCP-10`+`MCP-11`) is one defect seen
  by one detector. Report it once.
- A non-empty `errors` array means the run was incomplete. An empty findings list plus errors
  is **not** a clean repository, and the report says so.
- `rules_skipped_preconditions` lists rules whose preconditions this repository does not meet —
  an OAuth rule on a repo with no OAuth. Skipped is not passed.

## Reference material

- `references/mcp38-rules.json` — all 38 detection cards: mechanism, preconditions, observable
  artifacts, false-positive traps, severity anchors, remediation, verification, sources. Load a
  card when you need to judge a specific rule; do not read the whole file into context.
- `references/severity-model.md` — the two-axis model, the posture formula, and where CVSS maps
  honestly versus where it does not.
- `references/findings-schema.json` — the output contract.

## Known limits, stated up front

The report repeats these, and so should you if asked what the audit missed:

- **Runtime is invisible.** Shadow servers, live rug pulls, and Advanced Tool Poisoning (ATPA —
  instructions hidden in tool *output* or *error messages*) cannot be seen in a repository.
- **Code rules cover TypeScript/JavaScript and Python.** Go, Rust and Java MCP servers get
  inventory and configuration coverage only; the inventory says so when it sees them.
- **Tools registered through a project wrapper are not followed.** A server that registers
  tools via its own decorator (`@tools.reader(...)`) or a `ListTools` handler over static arrays
  yields zero extracted tools, and the code rules then reach only the files that construct the
  server. The report carries an `inventory` error when this happens: say plainly that the audit
  is incomplete, and never present its findings list as a clean result.
- **Runtime-generated schemas escape the MCP-11 key check.** Where `inputSchema` comes from a
  zod or Pydantic model rather than an object literal, only its emitted description strings are
  reviewed. `manifest_scan.py` reports how many schemas it could and could not parse.
- **Advisories come from a small pinned table, not a live lookup.** The scripts make no network
  requests. `--osv-out` writes a query file for a human to run against OSV.dev.
- **A repository shows declared configuration, not what is deployed.** Where no Dockerfile or
  Kubernetes manifest is present, Exposure is scored conservatively and the report says the
  deployment was not visible.
