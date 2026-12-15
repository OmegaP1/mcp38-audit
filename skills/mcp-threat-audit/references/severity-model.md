# Severity & Confidence Model

MCP-38 supplies STRIDE letters and five remediation-surface categories. It supplies **no scoring**. This
document defines the scoring this skill uses. Version `1.0.0`, frozen — change the version if you change
a number.

Two axes, computed independently, reported separately, **never multiplied into a single number**.

---

## Axis 1 — Severity

Three sub-axes, each an integer. Severity is their product, normalised to 0–10.

### Exposure (`E`) — can untrusted input reach the vulnerable path?

| `E` | Condition |
|:-:|---|
| **3** | Reachable from **untrusted external data**. Some tool in the reachable set ingests content the user does not control (web fetch, issue/email/document read, DB row from a shared system), so an indirect prompt injection can drive the path. |
| **2** | Reachable from **direct user input only**. The user must ask for it; no third-party data can trigger it. |
| **1** | Reachable **only by the operator**, or only at build/deploy time. Includes hygiene absences that amplify other findings but are not themselves driven by input. |
| **0** | **Not reachable from any input.** Dead code, a test-only path, a dependency on a code path nothing executes. |

`E = 0` forces `INFO` regardless of the other axes. This is the axis that stops the scanner reporting
`exec()` in a build script as a critical RCE.

### Impact (`I`) — what does the attacker get?

| `I` | Condition |
|:-:|---|
| **4** | Code execution on the host, or loss of a credential / token / key. |
| **3** | Arbitrary read or exfiltration of data the attacker should not have. |
| **2** | Integrity: tampering with data, config, or the agent's decisions. |
| **1** | Availability or cost: denial of service, denial of wallet, resource exhaustion. Also repudiation — the inability to reconstruct what happened. |

There is no `I = 0`. Pure reconnaissance is `I = 1`; a finding with no impact at all is not a finding.

### Blast radius (`B`) — how far does it reach?

| `B` | Condition |
|:-:|---|
| **4** | The **host**: filesystem outside the server's own directory, other processes, the host network. |
| **3** | **All connected agents or tenants** — a shared server, a shared context, a shared credential. |
| **2** | **A single MCP server** and everything it is authorised to touch. |
| **1** | **A single tool** and its own narrow scope. |

### The arithmetic

```
Raw   = E × I × B                    range 0 … 48
Score = round(10 × Raw / 48, 1)      range 0.0 … 10.0
```

| Band | Score |
|---|---|
| `CRITICAL` | ≥ 7.5 |
| `HIGH` | 5.0 – 7.4 |
| `MEDIUM` | 2.5 – 4.9 |
| `LOW` | 0.1 – 2.4 |
| `INFO` | 0.0 |

Multiplicative rather than additive, deliberately: a finding that scores maximum impact and maximum
blast radius but is unreachable should collapse to nothing, and only multiplication does that. The cost
is that the distribution is peaky — mid-range combinations cluster in `MEDIUM`. That is an accepted
trade-off, not an oversight.

### Severity ceilings clamp; they never promote

Every rule in `mcp38-rules.json` carries a `severity_ceiling`. After computing `Score`, the band is
clamped down to the ceiling if it exceeds it. **A ceiling never raises a band.** So `MCP-34` (ceiling
`MEDIUM`) can land on `LOW` and stays `LOW`; it can never land on `HIGH`.

Ceilings exist because the formula, left alone, will promote a missing `readOnlyHint` to `HIGH` on a
server with a broad blast radius. The finding is real and the fix is one line, but it is not a `HIGH`.

### Worked examples

| Finding | `E` | `I` | `B` | Raw | Score | Band |
|---|:-:|:-:|:-:|:-:|:-:|---|
| Tool param → `exec()`, server also ingests web content | 3 | 4 | 4 | 48 | 10.0 | `CRITICAL` |
| Tool param → `subprocess(shell=True)`, direct input only | 2 | 4 | 4 | 32 | 6.7 | `HIGH` |
| Same, but param constrained by a loose schema `pattern` | 1 | 4 | 4 | 16 | 3.3 | `MEDIUM` |
| `sdk < 1.24.0` + HTTP transport on a cloud instance | 3 | 4 | 4 | 48 | 10.0 | `CRITICAL` |
| Unpinned `npx -y` server, no lockfile | 1 | 4 | 2 | 8 | 1.7 | `LOW` |
| Internal hostname in an unauthenticated manifest | 3 | 1 | 2 | 6 | 1.3 | `LOW` (ceiling `MEDIUM`, not applied) |
| `readOnlyHint` omitted on a read-only handler | 1 | 2 | 1 | 2 | 0.4 | `LOW` |
| No logging on any handler, including destructive ones | 1 | 1 | 2 | 2 | 0.4 | `LOW` (ceiling `LOW`) |
| `exec()` in a build script, no handler reaches it | 0 | 4 | 4 | 0 | 0.0 | `INFO` |

---

## Axis 2 — Confidence

**Never collapsed into severity.** A `CRITICAL / POSSIBLE` and a `CRITICAL / CONFIRMED` demand different
responses: the second is a fix, the first is a question. Merging them is how scanners become ignorable.

| Confidence | Meaning | Evidence required |
|---|---|---|
| `CONFIRMED` | Deterministic proof. The evidence is the defect. | A `file:line` and a quoted snippet where the quoted text *is* the problem. A zero-width codepoint. A resolved lockfile version below a fixed version. A non-loopback `http://` URL. |
| `LIKELY` | Strong heuristic; a plausible benign reading exists but is unlikely. | `file:line` plus a stated reason the benign reading is improbable. |
| `POSSIBLE` | Semantic inference. An LLM read intent and could be wrong. | `file:line` plus the reasoning, shown, so the reader can disagree. |
| `UNVERIFIABLE` | Needs runtime or human input. | **Never attached to a finding.** Bucket C/D rules only, in the unassessed-surface section. |

Each rule also carries a `confidence_ceiling`. Bucket B rules cap at `POSSIBLE` for their
natural-language judgements — but their **deterministic subchecks** (MCP-10/11 Unicode scan, MCP-11
schema-key allowlist, MCP-13 homograph detection) may assert `CONFIRMED`, because a zero-width character
is a fact rather than an inference.

### Ranking

Sort by `Score` descending, then by confidence rank (`CONFIRMED` > `LIKELY` > `POSSIBLE`) descending.
**Lexicographic, not a product.** The report opens with the top 3–5 from this order, not with a table
of 38 rows.

---

## Repository posture score

Per-category subscores plus one headline number.

### Per-category subscore

For each paper category I–V:

```
penalty(f)   = weight(band) × multiplier(confidence)
subscore(C)  = max(0, 100 − Σ penalty(f) for all findings f in C)
```

| Band | `weight` | | Confidence | `multiplier` |
|---|:-:|---|---|:-:|
| `CRITICAL` | 40 | | `CONFIRMED` | 1.0 |
| `HIGH` | 20 | | `LIKELY` | 0.7 |
| `MEDIUM` | 8 | | `POSSIBLE` | 0.4 |
| `LOW` | 2 | | | |
| `INFO` | 0 | | | |

A category with **zero assessable rules** reports `N/A`, never `100`. Reporting 100 for a category the
scanner cannot see is the specific lie this whole design exists to avoid.

### Assessable denominator per category

Fixed by the Phase 2 triage. Every report prints this alongside the subscore:

| Category | Assessable | Total | Note |
|---|:-:|:-:|---|
| I — Semantic Manipulation & Poisoning | 5 | 6 | 4 of the 5 are bucket B — mostly `POSSIBLE` |
| II — Prompt Injection & Boundary Breaking | 5 | 7 | both prompt-injection rules are runtime-only |
| III — Identity, Trust & Supply Chain | 8 | 11 | the strongest category for static analysis |
| IV — Access Control & Logic Drift | **2** | **8** | **the weakest — 75% is runtime or human-factors** |
| V — Data Exfiltration & Resource Abuse | 5 | 6 | |
| **Total** | **25** | **38** | |

### Headline

```
headline = Σ (subscore(C) × assessable(C)) / Σ assessable(C)     over categories where assessable(C) > 0
```

Weighted by assessable-rule count, so a category the scanner barely covers cannot dominate the number.
Category IV contributes 2/25 of the headline because that is how much of it is visible.

### Stated limitations of the posture score

1. **It is not comparable between repositories.** Penalties are absolute, not size-normalised. A 200k-LOC
   server with three criticals scores worse than a 500-LOC server with three criticals, and it should —
   but the numbers are not a league table.
2. **A high score is not a safety claim.** It means few findings in the assessable 25 rules. The 13
   unassessed rules include the paper's most-exploited threats (MCP-19, MCP-20).
3. **Category IV's subscore is nearly meaningless alone** at 2/8 coverage. It is reported with the
   denominator attached, always.
4. **The weights are a judgement, not a measurement.** They were chosen so that one `CRITICAL / CONFIRMED`
   drops a category to 60 and three drop it to 0. No empirical calibration backs them.
5. **Confidence multipliers double-count deliberately.** A `POSSIBLE` finding contributes 40% of its
   weight *and* is already capped in severity. This is conservative on purpose: semantic findings should
   move the number a little, not a lot.

---

## Relationship to CVSS and AIVSS

**Where CVSS maps honestly.** For the traditional-exploit subset — MCP-07, MCP-08, MCP-09, MCP-26,
MCP-28, MCP-30, MCP-31, MCP-37 — CVSS v3.1/v4.0 works, because these have deterministic attack chains
with conventional attack vectors. The published CVEs use it: CVE-2025-6514 is CVSS 9.6
(`AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H`), CVE-2025-66414 is rated high. **Where a finding maps to one of
these rules and a CVE exists, the report cites the CVSS score verbatim rather than substituting its own.**

**Where CVSS does not map, and saying so plainly.** CVSS assumes a deterministic attack chain. It has no
vector component for inference-time manipulation, for agent autonomy, or for the fact that the same
poisoned description succeeds against one model and fails against another. Scoring MCP-15 preference
manipulation in CVSS requires inventing values for `AC` and `UI` that mean nothing. So this model does
not attempt it, and no CVSS-equivalent number is printed for Category I or IV findings.

**Why not AIVSS.** OWASP AIVSS (v0.8, 2026) is purpose-built for exactly this gap — CVSS v4.0 base plus
an Agentic AI Risk Score layer for autonomy, oversight, memory and multi-agent amplification. It is the
better conceptual fit and `research-foundation.md` recommends it. I did not adopt it wholesale for one
reason: **it is a moving 0.x specification, and freezing a moving target into a scanner's scoring means
every score becomes unreproducible the moment the spec revs.** What this model borrows instead is
AIVSS's core *principle* — separate the base bug from the agentic amplification — implemented as the
Blast-radius axis (`B = 3` is precisely "amplified across all connected agents"). If AIVSS reaches 1.0,
replacing this axis with the AARS layer is the intended migration and is a contained change.

---

## What this model does not do

- It does not estimate **likelihood of exploitation in the wild**. There is no threat-multiplier term.
- It does not model **chained findings**. Two `MEDIUM`s that compose into an `RCE` are reported as two
  `MEDIUM`s plus one composition finding (MCP-17/24), not as a single `CRITICAL`. The composition
  detector is the only place chaining is scored.
- It does not **age findings** or track them across runs.
- It assigns `E` from repository evidence. Where the deployment is not in the repository — no Dockerfile,
  no Kubernetes manifest — `E` is assigned the lower of the plausible values and the report says the
  deployment was not visible. Guessing upward inflates; guessing silently is worse.
