#!/usr/bin/env python3
"""
Final pass: apply the Phase 4 severity model, assemble the result document, and render
the human-readable Markdown report.

Consumes any number of candidate files (from the deterministic scripts and from the
analyst subagents), the inventory, and the rules reference. Produces:

  * findings.json  - validates against references/findings-schema.json
  * report.md      - opens with the findings that matter, not a 38-row table

Severity arithmetic, bands, ceilings and the posture formula are defined in
references/severity-model.md and implemented here. If the two disagree, the document
is authoritative and this file is wrong.

    python score_and_report.py --inventory inv.json --rules ../references/mcp38-rules.json \
        --candidates det.json man.json dep.json agent_*.json \
        --scanned-at 2026-08-19T10:00:00Z --wallclock 42.1 \
        -o findings.json --report report.md
"""
from __future__ import annotations

import argparse
import json
import os
import sys

SEVERITY_MODEL_VERSION = "1.0.0"
BANDS = [(7.5, "CRITICAL"), (5.0, "HIGH"), (2.5, "MEDIUM"), (0.1, "LOW"), (0.0, "INFO")]
BAND_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "NONE": -1}
WEIGHT = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 8, "LOW": 2, "INFO": 0}
CONF_MULT = {"CONFIRMED": 1.0, "LIKELY": 0.7, "POSSIBLE": 0.4}
CONF_ORDER = {"CONFIRMED": 3, "LIKELY": 2, "POSSIBLE": 1}


def band_for(score: float) -> str:
    for threshold, name in BANDS:
        if score >= threshold and not (threshold == 0.0 and score > 0):
            if threshold == 0.0 and score > 0:
                continue
            return name
    return "INFO"


def compute(exposure: int, impact: int, blast: int) -> tuple[float, str]:
    raw = exposure * impact * blast
    score = round(10.0 * raw / 48.0, 1)
    if score <= 0:
        return 0.0, "INFO"
    for threshold, name in BANDS:
        if threshold > 0 and score >= threshold:
            return score, name
    return score, "LOW"


def ceiling_of(rule_ceilings: dict, rule_ids: list[str]) -> str:
    """Most permissive ceiling among the tagged rules: a dual-tagged finding is not
    clamped below the rule that legitimately allows the higher band."""
    best, best_rank = "INFO", -1
    for rid in rule_ids:
        c = rule_ceilings.get(rid, "CRITICAL")
        if BAND_ORDER.get(c, 0) > best_rank:
            best, best_rank = c, BAND_ORDER.get(c, 0)
    return best


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--inventory", required=True)
    ap.add_argument("--rules", required=True)
    ap.add_argument("--candidates", nargs="*", default=[])
    ap.add_argument("--scanned-at", default="unknown")
    ap.add_argument("--wallclock", type=float, default=None)
    ap.add_argument("-o", "--out", default="findings.json")
    ap.add_argument("--report", default=None)
    ap.add_argument("--adjudicated", action="store_true",
                    help="The analyst subagents ran. Raw 'adjudicate' candidates are dropped, "
                         "because the agent output supersedes them; keeping both double-reports "
                         "every adjudicated finding.")
    args = ap.parse_args()

    inv = json.load(open(args.inventory, encoding="utf-8"))
    rulesdoc = json.load(open(args.rules, encoding="utf-8"))
    rules = {r["id"]: r for r in rulesdoc["rules"]}
    ceilings = {rid: r["severity_ceiling"] for rid, r in rules.items()}

    candidates, skipped, errors, notes = [], [], [], []
    for path in args.candidates:
        if not os.path.exists(path):
            errors.append({"pass": path, "message": "candidate file missing; that pass did not run"})
            continue
        try:
            d = json.load(open(path, encoding="utf-8"))
        except ValueError as exc:
            errors.append({"pass": path, "message": "unparseable candidate file: %s" % exc})
            continue
        candidates += d.get("candidates", [])
        skipped += d.get("skipped_preconditions", [])
        errors += d.get("errors", [])
        notes += d.get("notes", [])

    # ---------------- score
    findings = []
    dropped_cd = []
    superseded = 0
    unadjudicated = 0
    for cand in candidates:
        verdict = cand.get("verdict")
        if verdict == "adjudicate":
            if args.adjudicated:
                # The analyst layer ran and returned its own candidate for this sink (or
                # dropped it). Scoring the raw candidate as well would list every
                # adjudicated finding twice.
                superseded += 1
                continue
            unadjudicated += 1

        rids = cand["rule_id"]
        # HARD RULE: a bucket C/D rule may never produce a finding.
        buckets = {rules[r]["triage_bucket"] for r in rids if r in rules}
        if buckets and buckets <= {"C", "D"}:
            dropped_cd.append({"rule_id": rids, "file": cand.get("file"),
                               "reason": "bucket C/D rules cannot emit findings; dropped by the scoring gate"})
            continue

        sc = cand.get("scoring") or {}
        e = int(sc.get("exposure", 1))
        i = int(sc.get("impact", 1))
        b = int(sc.get("blast_radius", 1))
        score, band = compute(e, i, b)

        ceil = ceiling_of(ceilings, rids)
        clamped = False
        if BAND_ORDER.get(band, 0) > BAND_ORDER.get(ceil, 4):
            band, clamped = ceil, True

        conf = cand.get("confidence_hint", "LIKELY")
        if conf not in CONF_ORDER:
            conf = "LIKELY"

        f = {
            "rule_id": rids,
            "severity": band,
            "severity_score": score,
            "severity_clamped": clamped,
            "confidence": conf,
            "file": cand["file"],
            "line": cand["line"],
            "evidence": cand["evidence"],
            "why": cand["why"],
            "fix": cand["fix"],
            "scoring": {"exposure": e, "impact": i, "blast_radius": b,
                        "rationale": sc.get("rationale", "")},
            "detector": cand.get("detector", "unknown"),
            "false_positive_check": cand.get("false_positive_check", ""),
            "references": cand.get("references", []),
        }
        if cand.get("end_line"):
            f["end_line"] = cand["end_line"]
        if cand.get("cvss"):
            f["cvss"] = cand["cvss"]
        findings.append(f)

    findings.sort(key=lambda f: (-BAND_ORDER[f["severity"]], -f["severity_score"],
                                -CONF_ORDER[f["confidence"]], f["file"], f["line"]))

    # ---------------- unassessed surface (always emitted, even on a clean repo)
    pre = inv.get("preconditions", {})
    relevance = {
        "MCP-06": pre.get("has_http_transport", False),
        "MCP-12": pre.get("has_resources", False),
        "MCP-14": pre.get("multi_server", False) or pre.get("is_client_config", False),
        "MCP-18": pre.get("is_client_config", False),
        "MCP-36": False,
    }
    unassessed = []
    for rid, r in rules.items():
        if r["triage_bucket"] not in ("C", "D"):
            continue
        unassessed.append({
            "rule_id": rid,
            "name": r["name"],
            "bucket": r["triage_bucket"],
            "paper_category": r["paper_category"],
            "reason": r["triage_justification"].split(". ")[0] + ".",
            "prompt": r.get("posture_question") or r.get("checklist_item") or "",
            "relevant": relevance.get(rid, True),
        })
    unassessed.sort(key=lambda u: u["rule_id"])

    # ---------------- posture
    assessable_by_cat: dict[str, int] = {}
    total_by_cat: dict[str, int] = {}
    for r in rules.values():
        cat = r["paper_category"]
        total_by_cat[cat] = total_by_cat.get(cat, 0) + 1
        if r["triage_bucket"] in ("A", "B"):
            assessable_by_cat[cat] = assessable_by_cat.get(cat, 0) + 1

    penalty_by_cat: dict[str, float] = {}
    count_by_cat: dict[str, int] = {}
    for f in findings:
        cats = {rules[r]["paper_category"] for r in f["rule_id"] if r in rules}
        # a dual-tagged finding is charged once, to its lowest-numbered category
        cat = sorted(cats, key=lambda c: ["I", "II", "III", "IV", "V"].index(c))[0] if cats else "III"
        penalty_by_cat[cat] = penalty_by_cat.get(cat, 0.0) + WEIGHT[f["severity"]] * CONF_MULT[f["confidence"]]
        count_by_cat[cat] = count_by_cat.get(cat, 0) + 1

    categories = {}
    num, den = 0.0, 0
    for cat in ["I", "II", "III", "IV", "V"]:
        assessable = assessable_by_cat.get(cat, 0)
        sub = None if assessable == 0 else max(0.0, round(100.0 - penalty_by_cat.get(cat, 0.0), 1))
        categories[cat] = {"subscore": sub, "assessable": assessable,
                           "total": total_by_cat.get(cat, 0),
                           "findings_count": count_by_cat.get(cat, 0)}
        if sub is not None:
            num += sub * assessable
            den += assessable
    headline = round(num / den, 1) if den else None

    evaluated = sorted({r for f in findings for r in f["rule_id"]})

    doc = {
        "schema_version": "1.0.0",
        "rules_version": rulesdoc.get("$schema_version", "unknown"),
        "severity_model_version": SEVERITY_MODEL_VERSION,
        "target": {
            "root": inv["root"], "scanned_at": args.scanned_at,
            "files_scanned": inv.get("files_scanned", 0),
            "loc_scanned": inv.get("loc_scanned", 0),
        },
        "inventory_summary": {
            "has_mcp_surface": inv.get("has_mcp_surface", False),
            "roles": inv.get("roles", ["none"]),
            "languages": inv.get("languages", []),
            "transports": inv.get("transports", []),
            "tool_count": inv.get("tool_count", 0),
            "server_count": inv.get("server_count", 0),
            "deployment_visible": inv.get("deployment_visible", False),
        },
        "findings": findings,
        "unassessed_surface": unassessed,
        "posture": {
            "headline": headline,
            "categories": categories,
            "limitations": [
                "Not comparable between repositories: penalties are absolute, not size-normalised.",
                "A high score means few findings among the 25 assessable rules, not that the repository is safe.",
                "Category IV is only 2/8 assessable, so its subscore is nearly meaningless on its own.",
                "Weights are a documented judgement, not an empirical calibration.",
                "A repository scan sees declared configuration, never what is actually deployed and running.",
            ],
        },
        "coverage": {
            "rules_total": 38,
            "rules_assessable": sum(assessable_by_cat.values()),
            "rules_evaluated": len(evaluated),
            "rules_skipped_preconditions": sorted(set(skipped)),
            "rules_unassessable": len(unassessed),
        },
        "errors": errors,
    }
    if args.wallclock is not None:
        doc["target"]["wallclock_seconds"] = round(args.wallclock, 1)
    if superseded:
        notes.append("%d raw 'adjudicate' candidate(s) were superseded by analyst output and not "
                     "scored directly." % superseded)
    if unadjudicated and not args.adjudicated:
        doc["errors"] = doc["errors"] + [{
            "pass": "adjudication",
            "message": "%d candidate(s) were reported without analyst adjudication (run without "
                       "--adjudicated). Their sink was found but reachability and sanitiser "
                       "questions were not settled, so their confidence is a scanner hint rather "
                       "than a judgement." % unadjudicated}]
    # Server surface with no recognised tool registration means the code rules ran on the files
    # that construct the server, not on the modules holding the handlers. excel-mcp-server
    # registers ~25 tools through its own @tools.reader/@tools.destroyer wrapper; at pinned
    # commits 7 of 14 community servers extracted 0 tools. Without this, that read as clean.
    if inv.get("server_files") and not inv.get("tools"):
        doc["errors"] = doc["errors"] + [{
            "pass": "inventory",
            "message": "%d file(s) construct an MCP server but no tool registration was recognised. "
                       "Tools are probably registered through a project-specific wrapper or a "
                       "ListTools handler, so tool handlers outside %s were not scanned by the code "
                       "rules. An empty or short findings list here is NOT a clean result."
                       % (len(inv["server_files"]), ", ".join(inv["server_files"][:3]))}]
    if dropped_cd:
        doc["errors"] = doc["errors"] + [
            {"pass": "scoring_gate",
             "message": "%d candidate(s) tagged only with bucket C/D rules were dropped: those rules "
                        "cannot produce findings by design." % len(dropped_cd)}]

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
    print("findings written: %s (%d findings, %d unassessed, headline=%s)"
          % (args.out, len(findings), len(unassessed), headline))

    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(render(doc, rules, notes))
        print("report written: %s" % args.report)
    return 0


# ------------------------------------------------------------------ Markdown report

def render(doc: dict, rules: dict, notes: list[str]) -> str:
    inv = doc["inventory_summary"]
    F = doc["findings"]
    out: list[str] = []
    w = out.append

    w("# MCP Security Audit")
    w("")
    w("`%s`  ·  %s  ·  rules `%s`  ·  severity model `%s`"
      % (doc["target"]["root"], doc["target"]["scanned_at"],
         doc["rules_version"], doc["severity_model_version"]))
    w("")

    if not inv["has_mcp_surface"]:
        w("## No MCP surface found")
        w("")
        w("Scanned %d files and found no MCP server code, client configuration, or SDK import."
          % doc["target"]["files_scanned"])
        w("**Nothing was audited and nothing is asserted.** This is not a clean bill of health for")
        w("the repository — it means the MCP-38 taxonomy does not apply here.")
        w("")
        w("Markers looked for: `mcpServers` config objects (`.mcp.json`, `.cursor/mcp.json`,")
        w("`claude_desktop_config.json`, `.vscode/mcp.json`), `@modelcontextprotocol/sdk` and `mcp`")
        w("imports, `McpServer`/`FastMCP` constructors, and tool-registration calls.")
        return "\n".join(out) + "\n"

    # ---- headline findings
    top = F[:5]
    w("## What matters here")
    w("")
    if not top:
        w("No findings. %d of 38 rules were assessable and their detectors produced nothing on this"
          % doc["coverage"]["rules_assessable"])
        w("repository. See **Not assessed** below for the %d rules a repository scan cannot answer —"
          % doc["coverage"]["rules_unassessable"])
        w("that section is the honest remainder of your exposure, not a formality.")
    else:
        for n, f in enumerate(top, 1):
            w("**%d. %s — %s / %s**  `%s`" % (n, "+".join(f["rule_id"]),
                                              f["severity"], f["confidence"],
                                              "%s:%d" % (f["file"], f["line"])))
            w("")
            w("> %s" % f["why"])
            w("")
            w("```")
            w(f["evidence"][:300])
            w("```")
            w("")
            w("**Fix (%s):** %s" % (f["fix"]["kind"], f["fix"]["summary"]))
            w("")
    w("")

    # ---- posture
    p = doc["posture"]
    w("## Posture")
    w("")
    w("Headline **%s / 100**%s" % (p["headline"] if p["headline"] is not None else "N/A",
                                   "" if p["headline"] is None else
                                   "  (weighted by how much of each category is assessable)"))
    w("")
    w("| Category | Subscore | Assessable | Findings |")
    w("|---|---|---|---|")
    names = {"I": "Semantic Manipulation & Poisoning", "II": "Prompt Injection & Boundary Breaking",
             "III": "Identity, Trust & Supply Chain", "IV": "Access Control & Logic Drift",
             "V": "Data Exfiltration & Resource Abuse"}
    for cat in ["I", "II", "III", "IV", "V"]:
        c = p["categories"][cat]
        w("| %s — %s | %s | %d of %d rules | %d |"
          % (cat, names[cat],
             "**%s**" % c["subscore"] if c["subscore"] is not None else "N/A",
             c["assessable"], c["total"], c["findings_count"]))
    w("")
    for lim in p["limitations"]:
        w("- %s" % lim)
    w("")

    # ---- all findings
    if len(F) > len(top):
        w("## All findings")
        w("")
        w("| # | Rules | Severity | Confidence | Location | Detector |")
        w("|---|---|---|---|---|---|")
        for n, f in enumerate(F, 1):
            w("| %d | %s | %s%s | %s | `%s:%d` | `%s` |"
              % (n, "+".join(f["rule_id"]), f["severity"],
                 " ⤓" if f.get("severity_clamped") else "",
                 f["confidence"], f["file"], f["line"], f["detector"].split("/")[-1]))
        w("")
        w("`⤓` marks a finding whose computed band was clamped down by its rule's severity ceiling.")
        w("")

        w("### Detail")
        w("")
        for n, f in enumerate(F, 1):
            if n <= len(top):
                continue
            w("#### %d. %s — %s / %s" % (n, "+".join(f["rule_id"]), f["severity"], f["confidence"]))
            w("")
            w("`%s:%d`  ·  score %s (E=%d × I=%d × B=%d)"
              % (f["file"], f["line"], f["severity_score"], f["scoring"]["exposure"],
                 f["scoring"]["impact"], f["scoring"]["blast_radius"]))
            w("")
            w("```")
            w(f["evidence"][:300])
            w("```")
            w("")
            w("%s" % f["why"])
            w("")
            w("**Fix (%s):** %s" % (f["fix"]["kind"], f["fix"]["summary"]))
            w("")
            if f["scoring"].get("rationale"):
                w("*Score rationale:* %s" % f["scoring"]["rationale"])
                w("")
            if f.get("false_positive_check"):
                w("*False positives ruled out:* %s" % f["false_positive_check"])
                w("")
            if f.get("cvss"):
                cv = f["cvss"]
                w("*CVSS (cited, not computed):* %s%s%s"
                  % (cv.get("cve", ""),
                     " — %s" % cv["score"] if cv.get("score") else "",
                     " `%s`" % cv["vector"] if cv.get("vector") else ""))
                w("")

    # ---- unassessed surface
    w("## Not assessed — and why")
    w("")
    w("These %d of the 38 MCP-38 threats **cannot be assessed from a repository scan**. They are not"
      % len(doc["unassessed_surface"]))
    w("findings, they carry no severity, and their absence from the list above is not evidence that")
    w("they are absent from your system. Two of them — MCP-19 and MCP-20 — are the threats the paper")
    w("calls the most universally exploitable in MCP.")
    w("")
    relevant = [u for u in doc["unassessed_surface"] if u["relevant"]]
    other = [u for u in doc["unassessed_surface"] if not u["relevant"]]

    w("### Posture questions (runtime / deployment)")
    w("")
    for u in relevant:
        if u["bucket"] != "C":
            continue
        w("**%s %s**" % (u["rule_id"], u["name"]))
        w("")
        w("- *Why not assessable:* %s" % u["reason"])
        w("- *Answer this:* %s" % u["prompt"])
        w("")

    w("### Checklist items (human / organisational)")
    w("")
    for u in relevant:
        if u["bucket"] != "D":
            continue
        w("**%s %s**" % (u["rule_id"], u["name"]))
        w("")
        w("- *Why not assessable:* %s" % u["reason"])
        w("- *Check this:* %s" % u["prompt"])
        w("")

    if other:
        w("### Not applicable to this repository")
        w("")
        for u in other:
            w("- **%s** %s — the inventory found no surface for this here." % (u["rule_id"], u["name"]))
        w("")

    # ---- coverage
    cov = doc["coverage"]
    w("## Coverage — what this run actually did")
    w("")
    w("| | |")
    w("|---|---|")
    w("| Rules in the taxonomy | 38 |")
    w("| Assessable from a repository scan | %d |" % cov["rules_assessable"])
    w("| Rules that produced a finding here | %d |" % cov["rules_evaluated"])
    w("| Not assessable (posture / checklist) | %d |" % cov["rules_unassessable"])
    w("| Files read | %d |" % doc["target"]["files_scanned"])
    if doc["target"].get("wallclock_seconds") is not None:
        w("| Wall-clock | %ss |" % doc["target"]["wallclock_seconds"])
    w("")
    w("Inventory: roles `%s` · languages `%s` · transports `%s` · %d tools · %d configured servers · deployment manifests %s"
      % (", ".join(inv["roles"]), ", ".join(inv["languages"]) or "none",
         ", ".join(inv["transports"]) or "none", inv["tool_count"], inv["server_count"],
         "found" if inv["deployment_visible"] else "**not found** (Exposure scored conservatively)"))
    w("")

    if cov["rules_skipped_preconditions"]:
        w("**Rules skipped because their preconditions are not met here** — skipped, not passed:")
        w("")
        for s in cov["rules_skipped_preconditions"]:
            w("- %s" % s)
        w("")

    if notes:
        w("**Scanner notes:**")
        w("")
        for n in notes:
            w("- %s" % n)
        w("")

    if doc["errors"]:
        w("## Errors — this run was incomplete")
        w("")
        w("A pass that failed cannot have found anything. Treat the sections above as partial.")
        w("")
        for e in doc["errors"]:
            w("- `%s`: %s" % (e.get("pass", "?"), e.get("message", "")))
        w("")

    w("## What this audit does not cover")
    w("")
    w("- **Runtime behaviour.** It reads declared configuration and source. Shadow servers, live rug")
    w("  pulls, and anything that only exists once the agent is running are invisible to it.")
    w("- **Advanced Tool Poisoning (ATPA).** Instructions hidden in tool *output* or *error messages*")
    w("  are static-invisible by construction and need runtime monitoring.")
    w("- **Languages other than TypeScript/JavaScript and Python** for the code rules. Go, Rust and")
    w("  Java MCP servers get inventory and config coverage only.")
    w("- **Runtime-generated schemas.** Where `inputSchema` is produced from a zod or Pydantic model")
    w("  rather than an object literal, the MCP-11 schema-key check cannot run on it.")
    w("- **Reachability proof.** Where a sink is found, reachability from a tool parameter is judged,")
    w("  not proven. That is what the confidence axis is for.")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    sys.exit(main())
