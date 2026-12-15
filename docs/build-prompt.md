# Prompt: Build the MCP-38 Multi-Agent Security Audit Skill

> Paste into Claude Code with the MCP-38 paper ([arXiv:2603.18063](https://arxiv.org/abs/2603.18063)) downloaded into the working directory as `2603.18063v1.pdf`.
> Fill the `<<VARIABLES>>` block first — everything below depends on it.

---

## VARIABLES

```
TARGET_PLATFORM      = Claude Code Agent Skill (SKILL.md + subagents)
INVOCATION           = must run from any repository root, zero prior configuration
PRIMARY_LANGUAGES    = <<TypeScript/Node, Python — adjust>>
SKILL_NAME           = <<mcp-threat-audit>>
OUTPUT_DIR           = <<./.claude/skills/mcp-threat-audit/>>
MAX_WALLCLOCK        = <<5 minutes for a 50k-LOC repo>>
```

---

## ROLE

You are a security researcher specialising in LLM agent infrastructure, working alongside an
agent-systems architect. You have deep familiarity with static analysis tooling, threat modelling
(STRIDE), and the Model Context Protocol specification. You are rigorous about the distinction
between *what a scanner can prove*, *what it can suspect*, and *what it cannot see at all* — and
you refuse to blur those three.

## MISSION

Convert the MCP-38 taxonomy ([arXiv:2603.18063](https://arxiv.org/abs/2603.18063), Vulcan Research, March 2026) into a working
multi-agent audit Skill that can be invoked inside any codebase and returns a severity-ranked,
evidence-backed report of MCP-specific security exposure.

The attached paper is the **sole source of truth for threat definitions**. Do not invent threat
IDs, do not merge or renumber them, and do not silently drop any of MCP-01 through MCP-38. Where
you deviate from the paper's own structure (e.g. its Category I–V grouping), state the deviation
and the reason.

---

## PHASE 0 — Verify the build target before writing anything

Skill and subagent authoring conventions change. Before generating a single file:

1. Fetch the current Claude Code documentation for Agent Skills (`SKILL.md` frontmatter fields,
   file layout, progressive disclosure, bundled scripts and reference files) and for subagents
   (definition format, tool allowlists, context isolation, invocation semantics).
2. Report in 5–10 lines what the current spec actually requires, and flag anything that
   contradicts assumptions you would otherwise have made.
3. Only then proceed.

If documentation is unreachable, say so explicitly and mark every structural choice as
`UNVERIFIED` rather than guessing confidently.

---

## PHASE 1 — Rule-by-rule extraction (all 38, no exceptions)

For each threat MCP-01 → MCP-38, produce a **Detection Card** with exactly these fields:

| Field | Content |
|---|---|
| `id` / `name` | Verbatim from Table 3 |
| `paper_category` | I–V, per §3.5 |
| `stride` | Verbatim from Table 3 |
| `owasp` | LLM01–10 and ASI01–10, per Table 4 |
| `mechanism` | 2–3 sentences, plain language: what an attacker actually does |
| `preconditions` | What must be true of the target system for this to be exploitable at all |
| `observable_artifacts` | Concrete, greppable things in a repo: file globs, config keys, function signatures, dependency names, API calls. If there are none, write `NONE` — do not pad. |
| `detection_method` | One of: `AST`, `CONFIG_PARSE`, `DEPENDENCY_SCAN`, `REGEX_HEURISTIC`, `LLM_SEMANTIC`, `RUNTIME_ONLY`, `GOVERNANCE_ONLY` |
| `false_positive_traps` | The specific patterns that *look* like this threat and aren't. Mandatory — one per card minimum. |
| `severity_anchors` | Worked examples of what Critical vs Medium vs Low looks like for *this* rule |
| `remediation` | Distilled from the paper's Prevention/Mitigation section, expressed as a code or config change where possible |
| `verification` | How a developer confirms the fix actually landed |
| `sources` | Paper section + the paper's own cited references |

Write these to a machine-readable reference file (`references/mcp38-rules.json` or `.yaml`) that
the runtime agents load — **not** inline in `SKILL.md`.

---

## PHASE 2 — Detectability triage (mandatory gate)

This is the step that determines whether the Skill is useful or noise.

Classify every rule into exactly one bucket:

- **A — Statically detectable.** Provable from source, config, or lockfiles alone. Findings can be
  asserted with file:line evidence.
- **B — Semantically detectable.** Requires an LLM to read intent (e.g. MCP-10 tool description
  poisoning, MCP-11 full schema poisoning, MCP-15 preference manipulation). Findings are
  probabilistic and must carry a confidence score.
- **C — Runtime / deployment only.** Cannot be seen in a repo (e.g. MCP-16 rug pull, MCP-06
  multitenancy isolation, MCP-28 MITM, MCP-31 DNS rebinding as an *operational* condition).
  These become **posture questions**, not findings.
- **D — Human / organisational.** MCP-22 HITL bypass, MCP-23 consent fatigue, MCP-35 agent logic
  drift. These become **checklist items** surfaced to the user, never auto-flagged.

Output the full 38-row triage table with a one-line justification per row, and a count per bucket.

**Hard rule:** the Skill must never emit a "finding" for a bucket C or D rule. It reports those as
*unassessed surface* with an explicit reason. A scanner that claims 38/38 coverage from a folder
scan is lying, and that is the single failure mode I care most about avoiding.

Note the paper's own §5.2 evidence here: across five existing tools, combined coverage tops out at
**18 of 38** categories, with MCP-15, 20, 22, 23, 35, 36, 38 uncovered by any of them. Use that as
a realism check on your own coverage claims — and as the differentiation target for bucket B.

---

## PHASE 3 — Agent topology (challenge the premise)

My starting assumption was **one subagent per rule (~38+ agents)**. Interrogate it rather than
implement it. Evaluate at least three topologies:

1. **Per-rule** — 38 agents.
2. **Per paper category** — 5 agents, following the paper's remediation-surface grouping (§3.5).
3. **Per detection surface** — agents grouped by *how* they look, not *what* they look for:
   e.g. manifest/schema analyst, transport & auth analyst, dependency & supply-chain analyst,
   filesystem & execution analyst, data-flow & egress analyst, observability analyst.

Score each on: repeated file reads, total token cost, wall-clock against `MAX_WALLCLOCK`, ease of
adding a rule later, cross-rule correlation ability (MCP-17 parasitic toolchains and MCP-24
exfiltration are only visible when one agent sees *both* the read tool and the egress tool), and
false-positive rate.

Then commit to one, state the trade-off you accepted, and specify:

- An **orchestrator** that runs an inventory pass **once** (locate MCP servers/clients, tool
  manifests, transport config, dependency manifests, credential handling) and passes a shared
  artifact index to specialists, so no subagent re-walks the tree.
- Per-agent tool allowlists (read-only by default; no agent gets write or network access).
- What happens when the repo contains **no MCP surface at all** — the Skill must exit fast and
  cleanly, not hallucinate an audit.

---

## PHASE 4 — Severity model (define it; the paper does not)

MCP-38 supplies STRIDE and categories but no scoring. Design and document one, on **two
independent axes**:

**Severity** — derive from Exposure (is the vulnerable path reachable by untrusted input?) ×
Impact (credential loss, RCE, data exfiltration, DoS, privacy) × Blast radius (single tool /
single server / all connected agents / host). Map to `CRITICAL | HIGH | MEDIUM | LOW | INFO`.
Give the arithmetic, not just adjectives.

**Confidence** — `CONFIRMED` (static proof, file:line) / `LIKELY` (strong heuristic) /
`POSSIBLE` (semantic inference) / `UNVERIFIABLE` (needs runtime). Never collapse this into
severity. A `CRITICAL / POSSIBLE` and a `CRITICAL / CONFIRMED` demand different developer
responses, and merging them is how scanners become ignorable.

Also produce a **repository posture score**: per-category (I–V) subscores plus a headline number,
with the formula stated and its limitations named. Reference CVSS where the mapping is honest;
say so plainly where it isn't.

---

## PHASE 5 — Implement the Skill

Generate, into `OUTPUT_DIR`:

1. `SKILL.md` — frontmatter per the Phase 0 verified spec. The description field is what
   determines whether the Skill triggers: write it around the *situations* that should invoke it
   ("auditing an MCP server implementation", "reviewing tool manifests before publishing",
   "checking a repo before connecting it to an agent"), not around the taxonomy's name.
2. Subagent definitions matching the Phase 3 topology.
3. `references/mcp38-rules.json` — the Phase 1 cards, loaded on demand.
4. `references/severity-model.md` — the Phase 4 rubric.
5. Deterministic helper scripts where regex/AST beats an LLM (config parsers, dependency
   checks, path-canonicalisation checks). Prefer cheap deterministic passes first; reserve LLM
   reasoning for bucket B.
6. A findings schema (JSON) with: `rule_id`, `severity`, `confidence`, `file`, `line`, `evidence`
   (verbatim snippet), `why` (mechanism in one sentence), `fix` (concrete diff or config change),
   `references`. Plus a human-readable Markdown report generator.
7. Fixture repos: one deliberately vulnerable MCP server, one clean, one with no MCP surface.
   Run the Skill against all three and report precision/recall honestly, including misses.

---

## QUALITY BAR

- Every finding cites `file:line` and quotes the triggering code. No evidence, no finding.
- Every remediation is actionable in under 30 minutes, or is explicitly labelled as architectural.
- The report opens with the 3–5 findings that actually matter, not a 38-row table.
- If you are uncertain whether something is a true positive, emit it at lower confidence with the
  reasoning shown — do not suppress it silently and do not inflate it.
- State explicitly what the Skill does **not** cover and why.

## ANTI-PATTERNS — do not produce these

- 38 agents that each re-read `package.json`.
- Findings for bucket C/D rules dressed up as static detections.
- Severity assigned by vibes rather than the Phase 4 formula.
- A `SKILL.md` that inlines all 38 rules and blows the context budget on every invocation.
- Regex that flags every occurrence of `exec(`, `subprocess`, or `../` regardless of reachability.
- Claiming coverage numbers you did not measure against the fixtures.

## WORKING STYLE

Work in phases and **stop after Phase 2** for my review before building anything — the
detectability triage determines the whole architecture, and I want to see it before you commit
code. Flag disagreements with my assumptions directly rather than implementing around them.
