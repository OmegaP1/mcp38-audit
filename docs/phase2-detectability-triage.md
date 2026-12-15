# Phase 0–2 Report: MCP-38 Audit Skill

**Status:** stopped at the Phase 2 gate for review, as instructed. No skill code, subagents, or scripts written.
**Artifact produced:** [`.claude/skills/mcp-threat-audit/references/mcp38-rules.json`](../.claude/skills/mcp-threat-audit/references/mcp38-rules.json) — 38 detection cards, 151 KB, machine-validated.

---

## Phase 0 — Build target verified

Fetched live from `code.claude.com/docs/en/skills` and `/sub-agents` on 2026-08-18. Both reachable; nothing is marked `UNVERIFIED`.

1. **`SKILL.md` frontmatter: every field is optional**, including `name` — it defaults to the directory name and, in a personal or project skill, sets only the display label. The command still comes from the directory. `description` is merely *Recommended*.
2. `description` + `when_to_use` are **truncated at 1,536 characters** in the skill listing. Body should stay **under 500 lines**; `references/`, `scripts/`, `assets/` load only when the body points at them. Scripts are *executed*, not read into context.
3. **The skill body persists in context for the whole session** once invoked and is never re-read. Standing instructions, not one-time steps.
4. `allowed-tools` **pre-approves and does not restrict**; `disallowed-tools` is what removes tools from the pool. Both clear on the next user message. `${CLAUDE_SKILL_DIR}` / `${CLAUDE_PLUGIN_ROOT}` expand in both the body and `allowed-tools` Bash rules, so a bundled script can run prompt-free.
5. Only six fields (`name, description, license, compatibility, metadata, allowed-tools`) survive outside Claude Code — anything else is a hard packaging error on claude.ai / Skills API.
6. **Subagents: only `name` and `description` are required.** `tools` is an allowlist that inherits nothing when set; `disallowedTools` is applied first, then `tools` resolves against the remainder.
7. Each subagent gets a fresh context and returns only its final output. `Explore` and `Plan` skip CLAUDE.md and the git-status snapshot — cheaper for a discovery pass.
8. **Plugin-provided subagents silently ignore `hooks`, `mcpServers`, and `permissionMode`.** Audit agents must be architected to need none of these.

**Contradiction with an assumption I would otherwise have made:** I would have written `name:` as required in both file types and relied on `allowed-tools` to *sandbox* the audit agents. Both are wrong. Read-only enforcement has to come from the subagent `tools` allowlist, not from skill frontmatter.

**Contradiction with `research-foundation.md`:** it states subagent *"Required fields: `name`, `description`"* — correct — but also implies `name` is required in `SKILL.md`. It is not. Everything else in Part A checks out against the live docs.

---

## Phase 1 — 38 detection cards

All 38 IDs present, none invented, merged, renumbered, or dropped. Validation gate passes with zero problems:

| Check | Result |
|---|---|
| ID sequence `MCP-01`…`MCP-38` | exact, no gaps |
| All 18 required card fields non-empty | pass |
| ≥1 `false_positive_traps` entry per card | pass (38/38) |
| Bucket C/D cards have `severity_ceiling: NONE` **and** a posture question or checklist item | pass |
| Bucket A/B cards have a non-NONE severity ceiling | pass |
| Paper category distribution | I=6, II=7, III=11, IV=8, V=6 |
| OWASP inversion round-trips | LLM01–10 all covered, ASI01–10 all covered — matches the paper's own §5.1 claim |

### Two extraction traps worth knowing about

**Table 4 is silently wrong under normal PDF text extraction.** `pdftotext -layout` offsets the threat column two rows above its label, so a naive read assigns *Supply Chain Vulnerabilities* → `MCP-03, MCP-07, MCP-08…`. I recovered the true mapping by extracting text-matrix Y-coordinates with `pypdf` and grouping by row. Sanity check: the paper's MCP-23 prose says *"maps to ASI09 Human-Agent Trust Exploitation"*, and the coordinate-recovered table agrees. The naive read does not. **Any tool built from a linear extraction of this paper has the wrong OWASP map for all 20 items.**

**Table 3's MCP-09 row visually merges with MCP-10.** Recovered: MCP-09 = `T, I, D` / Cat II; MCP-10 = `T` / Cat I.

### Paper inconsistencies recorded in the JSON

- **MCP-09 category conflict.** Table 3 says Category **II**; §3.5 says Category III *"also includes traditional web vulnerabilities (e.g., SSRF, XSS)"*. I treat Table 3 as authoritative and record the conflict.
- **MCP-15 naming.** `(MPMA)` in Table 3, `(PMPA)` in the §4 heading. Using MPMA, matching Wang et al.

### Deviations from your Phase 1 spec (stated, not silently resolved)

1. **`detection_method` is not always one value.** You asked for exactly one. Several rules genuinely need a cheap deterministic pass *plus* a second technique — MCP-26 is `DEPENDENCY_SCAN` primary but needs `CONFIG_PARSE` to see `npx` targets that appear in no lockfile. Each card carries one **primary** `detection_method` and an explicit `secondary_detection_methods` array.
2. **Added `severity_ceiling` and `confidence_ceiling` per card.** Without them the Phase 4 arithmetic will happily promote a missing-`readOnlyHint` observation to HIGH. The ceiling is a hard clamp applied after the formula.
3. **Added `deterministic_subcheck`** to MCP-10 and MCP-11 (see below), and `shared_detector_note` where two rules share one detector.

---

## Phase 2 — Detectability triage (the gate)

**Bucket definitions applied.** A = provable from source/config/lockfiles, asserted with `file:line`. B = requires an LLM to read intent, probabilistic, must carry a confidence score. C = runtime/deployment only, becomes a **posture question**, never a finding. D = human/organisational, becomes a **checklist item**, never auto-flagged.

**The test I applied consistently, to stop myself flip-flopping:** *can the scanner point at a line and say "this line is the problem, change it"?* If yes → A or B. If the answer is only "something that isn't here should be" over an unbounded set of possible somethings → C or D. This is what kept MCP-19/20 (absence of sanitisation) and MCP-06 (module-level state) out of A, where a coverage-maximising instinct would have put them.

### The 38-row table

| ID | Name | Cat | Bucket | One-line justification |
|---|---|---|---|---|
| MCP-01 | Identity Spoofing / Improper Authentication | III | **C** | Impersonation happens at the far end of a connection the repo doesn't contain; the adjacent static signals belong to MCP-29 and MCP-27. |
| MCP-02 | Credential Theft / Token Theft | III | **A** | Env-dumping handler is an AST match on a return expression; a literal secret in a config `env` block is a config parse. Both positive. |
| MCP-03 | Replay Attacks / Session Hijacking | III | **A** | `Math.random()` reaching a session ID, or a `state` param read and never compared, are positive patterns at a line. Narrow: only OAuth/session repos. |
| MCP-04 | Privilege Escalation & Confused Deputy | IV | **A** | Constant `client_id`, prefix-matched `redirect_uri`, open `/register` — all quotable. Narrow: only OAuth proxies. |
| MCP-05 | Excessive Permissions / Overexposure | IV | **A** | Roots, scopes and annotation blocks are declared literally; `readOnlyHint:true` on a writing handler is a positive two-line contradiction. |
| MCP-06 | Improper Multitenancy & Isolation Failure | IV | **C** | Isolation is a deployment property. Module-level state as a proxy would flag every correct single-tenant server. |
| MCP-07 | Command Injection | II | **A** | Textbook taint: handler param → shell sink, with the sanitiser check decidable from the AST. |
| MCP-08 | File System Exposure / Path Traversal | II | **A** | Param → filesystem API with canonicalisation present-or-absent on the path; `path.join(ROOT, absolutePath)` is a positive bug. |
| MCP-09 | Traditional Web Vulnerabilities (SSRF, XSS) | II | **A** | Tainted host reaching a network sink is provable; unescaped HTML interpolation is a positive sink match. |
| MCP-10 | Tool Description Poisoning | I | **B** | "Does this text steer the model" is an intent judgement, and pattern-matching it is the documented ~78% FP failure. *Carries a deterministic Unicode/hidden-channel subcheck that may assert CONFIRMED.* |
| MCP-11 | Full Schema Poisoning | I | **B** | Same split — a `title` carrying an instruction is a judgement. *Carries a deterministic JSON-Schema key-allowlist subcheck (`extra`, `note`) that may assert CONFIRMED.* |
| MCP-12 | Resource Content Poisoning | I | **C** | The payload lives in a wiki page or DB row fetched at runtime. Committed static resources fold into the MCP-10 sweep rather than claiming the dynamic case. |
| MCP-13 | Tool Shadowing / Name Spoofing | I | **A** | Name collision, Levenshtein proximity and homograph detection over the declared name set are exact computations on repo data. |
| MCP-14 | Cross-Server Tool Shadowing | I | **B** | The artifact is "a description instructing about a tool this server doesn't own" — a judgement about reference and scope. Only assesses whether *this* repo is the shadowing party. |
| MCP-15 | Preference Manipulation (MPMA) | I | **B** | A superlative is marketing until it's manipulation. Nothing here is provable. Hard `POSSIBLE` ceiling. One of the paper's seven uncovered categories. |
| MCP-16 | Rug Pull / Dynamic Behavior Change | III | **C** | A rug pull is a difference between two points in time; a snapshot sees one. Its static preconditions live in MCP-26/27 where they're honest. |
| MCP-17 | Parasitic Toolchain / Connector Chaining | II | **B** | Capability legs are AST-provable; "this pair is an exfiltration path" is judgement. Reports risk *surface*, not exploit. **The differentiator.** |
| MCP-18 | Shadow MCP Servers | III | **C** | The threat is servers the scan cannot see. Enumerating declared servers and reporting "no shadows" is false assurance. |
| MCP-19 | Prompt Injection (Direct) | II | **C** | The payload is the user's runtime input. "No sanitisation found" is an absence-proof that fires on every repo. |
| MCP-20 | Prompt Injection (Indirect via Data) | II | **C** | Payload is third-party data. The visible part — which tools ingest untrusted content — feeds the MCP-17 detector instead of being claimed here. |
| MCP-21 | Overreliance on LLM Safeguards | IV | **D** | A design-posture question about *where* security is enforced; the PEP may correctly live in a gateway outside the repo. |
| MCP-22 | Insecure HITL Bypass | IV | **D** | The dialog is rendered by the host client. A server repo contains neither the dialog nor the user. |
| MCP-23 | Consent / Approval Fatigue | IV | **D** | Approval frequency is an operational measurement, not a repo property. Paper's seven-uncovered list. |
| MCP-24 | Data Exfiltration via Tool Output | V | **B** | Same detector as MCP-17, egress side. **One finding per pair, dual-tagged 17+24 — never counted twice.** |
| MCP-25 | Privacy Inversion / Data Aggregation | V | **C** | ⚠️ **Judgement call — see below.** A multi-domain manifest is the product, not a defect. |
| MCP-26 | Supply Chain Compromise | III | **A** | Lockfiles and OSV joins are deterministic. Key detail: `npx`/`uvx` targets in `mcpServers.args` are real dependencies that no ordinary scanner sees. |
| MCP-27 | Missing Integrity Verification | III | **A** | Unlike MCP-16, the snapshot *can* answer "are the pins present?" Floating versions, no lockfile, runtime remote code load — all quotable. Capped MEDIUM/LIKELY. |
| MCP-28 | Man-in-the-Middle / Transport Tampering | III | **A** | Non-loopback `http://` in a config, `rejectUnauthorized:false`, `verify=False` are facts, not inferences. |
| MCP-29 | Protocol Gaps / Weak Transport Security | III | **A** | ⚠️ Weakest A. Trigger is a *positive combination* (HTTP transport + external bind), capped `LIKELY` because auth usually lives in an ingress. Demotion candidate. |
| MCP-30 | Insecure stdio Descriptor Handling | III | **A** | `stdio:'inherit'`, `close_fds=False`, stdout writes in a stdio server — explicit named options at a line. Very narrow population. |
| MCP-31 | MCP Endpoint / DNS Rebinding | III | **A** | ⚠️ **Deviates from your brief — see below.** |
| MCP-32 | Unrestricted Network Access & Lateral Movement | V | **A** | Parameter-derived host reaching a socket, `hostNetwork:true`, port-range loops. Deliberately deduped against MCP-09. |
| MCP-33 | Resource Exhaustion / Denial of Wallet | V | **A** | ⚠️ Borderline. A `fetch` with no timeout in a tool handler is one line with a one-line fix. Capped MEDIUM. Demote if fixtures show noise. |
| MCP-34 | Tool Manifest Reconnaissance | V | **A** | An internal hostname or a real example value in a manifest field is an exact match. Capped MEDIUM — the finding is the *leaked specifics*, never "a manifest exists". |
| MCP-35 | Planning / Agent Logic Drift | IV | **D** | Drift is a trajectory across a conversation. The paper's own mitigations are agent-runtime operating procedures. |
| MCP-36 | Multi-Agent Context Hijacking | IV | **C** | Architectural/runtime property of an orchestration layer, not human factors — hence C, not D. An MCP server repo has no shared agent context. |
| MCP-37 | Sandbox Escape | II | **A** | `docker.sock` mounts, `privileged:true`, `cap_add: SYS_ADMIN`, param→`eval` — literal declarations. |
| MCP-38 | Invisible Agent Activity / No Observability | V | **A** | ⚠️ **Deviates from the paper's baseline — see below.** Capped LOW/LIKELY. |

### Counts

| Bucket | Count | Meaning |
|---|---|---|
| **A** — statically detectable | **19** | Emit findings with `file:line` + quoted evidence |
| **B** — semantically detectable | **6** | Emit findings with a mandatory confidence score |
| **C** — runtime / deployment only | **9** | **Posture questions.** Never a finding. |
| **D** — human / organisational | **4** | **Checklist items.** Never auto-flagged. |
| **Total** | **38** | |

**Assessable surface: 25 of 38. Unassessed surface: 13 of 38** (9 posture questions + 4 checklist items), each reported with an explicit reason.

### Realism check against the paper's §5.2 — and a caution

The paper's evaluation of five tools puts their **combined union at 18/38**, with MCP-15, 20, 22, 23, 35, 36, 38 covered by nobody. My 25 exceeds that, and I want to be explicit about why that is not automatically a win:

- **Of my seven "uncovered by anyone" categories: 20, 22, 23, 35, 36 stay uncovered here too** (C/C→D/D/C). I only claim two of the seven — **MCP-15** (bucket B, `POSSIBLE` ceiling, deliberately a differentiation target) and **MCP-38** (bucket A, `LOW` ceiling, a deviation I flag below). That is a modest, defensible delta, not a coverage breakthrough.
- **A "bucket A" rule is not a working detector.** Seven of the nineteen have narrow preconditions (03, 04, 30 fire only on specific repo shapes) or capped severity (27, 29, 33, 34, 38). Firing at all is not the same as firing usefully.
- **My realistic estimate of high-precision, broadly-firing detectors is 13–15**, not 25: MCP-02, 05, 07, 08, 09, 10 (Unicode leg), 11 (allowlist leg), 13, 17/24, 26, 28, 31, 37. This is consistent with `research-foundation.md`'s 15–20 estimate.
- **Every one of these numbers is unmeasured.** Precision and recall are Phase 5 outputs against fixtures. Until then, "25/38 addressed" is a *design* claim, and I will not put a coverage figure in any report that fixtures have not produced.

### Three calls I want you to overrule or confirm

**1. MCP-31 (DNS Rebinding) → A, against your brief.** You listed it as C, "as an *operational* condition." The rebinding event is indeed runtime — but its precondition is `@modelcontextprotocol/sdk < 1.24.0` **resolved in a lockfile**, joined with an HTTP transport constructor in code. Both are exact and quotable, and together they are a published CVE (CVE-2025-66414, insecure-default CWE-1188). Telling a developer "your lockfile pins 1.21.3 and you construct a `StreamableHTTPServerTransport` at `server.ts:40`" is a 30-second fix. Demoting that to a posture question throws away the single highest-value deterministic MCP-specific check available. The finding asserts the vulnerable *configuration*, never the attack.

**2. MCP-38 (No Observability) → A, against the paper's own baseline.** The paper says no tool covers it and you treated it as unassessable. But "no logging call exists on any registered handler, in a server importing no logging library" is exhaustive and decidable, and it anchors on a real line — the `delete_file` handler that records nothing. I capped it at **LOW severity / LIKELY confidence** because transport- or gateway-level logging is invisible at the handler and is the dominant false positive. If the fixtures show that FP dominating, demote to C. Flagging it because it is the one place I am claiming something the literature says nobody claims.

**3. MCP-25 (Privacy Inversion) → C, and I am least sure of this one.** Detecting "this manifest spans calendar + location + messages" is cheap. But it is not a vulnerability — it is the design of most useful assistants, and emitting it is exactly the noise you said you care most about avoiding. So: posture question. If you would rather have it as a bucket B signal at `INFO`/`POSSIBLE`, that is defensible and I will move it. **Related concern:** the *same* argument applies to MCP-33 and MCP-29, my two weakest A's. If you want a stricter bar, moving 29 and 33 to C gives **A=17, B=6, C=11, D=4** — a smaller, harder-to-attack claim.

---

## What this triage implies for Phase 3 (not yet decided — flagging early)

Your opening assumption of ~38 agents is already dead on this table's arithmetic: **13 rules produce no findings at all**, so 13 of those agents would exist to emit a static sentence. And 6 shared/deduped detectors (17+24, 10+11 Unicode, 09/32 overlap) mean per-rule agents would *actively prevent* the correlation those rules need — MCP-17 is only visible to something that sees the read tool and the egress tool together. I will argue for **per-detection-surface** in Phase 3 and score it against the alternatives as you asked.

---

## Blocking questions before Phase 3

1. **Your `VARIABLES` block still has `<<placeholders>>`.** I proceeded with the defaults shown (`SKILL_NAME = mcp-threat-audit`, `OUTPUT_DIR = ./.claude/skills/mcp-threat-audit/`, `PRIMARY_LANGUAGES = TypeScript/Node + Python`). Confirm, especially the languages — if Go MCP servers matter, several bucket-A cards need Go artifacts added.

2. **Skill vs. plugin — an unresolved conflict between your two sources.** Your brief says `TARGET_PLATFORM = Claude Code Agent Skill`, `OUTPUT_DIR = ./.claude/skills/…`. But `research-foundation.md` argues a **plugin** is the only vehicle that satisfies your own `INVOCATION = must run from any repository root, zero prior configuration` — a project-scoped skill in `.claude/skills/` exists only in *this* repo and travels nowhere. Three options: (a) build to `~/.claude/skills/` + `~/.claude/agents/` for user scope, (b) build as a plugin with a `marketplace.json`, (c) build the skill in-repo as specified and accept it is a prototype. I recommend **(b)** — it is the only one that meets your stated invocation requirement, and the trade-off is that plugin subagents cannot use `hooks`/`mcpServers`/`permissionMode`, which these read-only agents don't need anyway. Say the word and I'll restructure.

3. **`MAX_WALLCLOCK = 5 minutes for 50k LOC` — I think this is the real architectural constraint** and it is what will kill any topology above ~6 agents once each does its own file reads. Confirm it's a hard budget rather than an aspiration, because it changes the Phase 3 answer.

4. **Three calls above** (MCP-31, MCP-38, MCP-25 — plus the optional stricter bar on 29/33).

Nothing beyond this file and the rules JSON has been written. Phase 3 starts on your say-so.
