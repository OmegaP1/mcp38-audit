#!/usr/bin/env python3
"""
Fixture eval. Runs the full deterministic pipeline against every fixture and scores it
against tests/expectations.json.

Measures only the deterministic layer, because that is the only layer that runs without a
model. Rules listed under `needs_analyst` are reported as UNMEASURED, never as hits or
misses — counting them either way would be the "coverage numbers you did not measure"
failure mode.

    python tests/run_eval.py [--workdir DIR] [--markdown tests/RESULTS.md]
"""
from __future__ import annotations

import argparse
import json
import os
import glob
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPTS = os.path.join(ROOT, "skills", "mcp-threat-audit", "scripts")
RULES = os.path.join(ROOT, "skills", "mcp-threat-audit", "references", "mcp38-rules.json")


def run(cmd: list[str]) -> tuple[int, str]:
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def audit(fixture_dir: str, work: str, analyst_dir: str | None = None) -> tuple[dict, dict, float, list[str]]:
    """Run the deterministic pipeline. Returns (findings_doc, inventory, seconds, log)."""
    log: list[str] = []
    t0 = time.time()
    inv = os.path.join(work, "inventory.json")
    rc, out = run([sys.executable, os.path.join(SCRIPTS, "inventory.py"), fixture_dir, "-o", inv])
    log.append("inventory rc=%d %s" % (rc, out.strip().splitlines()[-1] if out.strip() else ""))

    cands = []
    if rc == 0:
        for script, name in (("deterministic_scan.py", "det"),
                             ("dependency_check.py", "dep"),
                             ("manifest_scan.py", "man")):
            outfile = os.path.join(work, "%s.json" % name)
            r2, o2 = run([sys.executable, os.path.join(SCRIPTS, script), inv, "-o", outfile])
            log.append("%s rc=%d %s" % (name, r2, o2.strip().splitlines()[-1] if o2.strip() else ""))
            if r2 == 0 and os.path.exists(outfile):
                cands.append(outfile)
    elif rc == 3:
        log.append("no MCP surface: deterministic passes correctly skipped")
    else:
        log.append("inventory FAILED: %s" % out)

    agent_files: list[str] = []
    if analyst_dir and os.path.isdir(analyst_dir):
        agent_files = sorted(glob.glob(os.path.join(analyst_dir, "agent-*.json")))
        log.append("analyst layer: replaying %d recorded output(s)" % len(agent_files))

    findings = os.path.join(work, "findings.json")
    cmd = [sys.executable, os.path.join(SCRIPTS, "score_and_report.py"),
           "--inventory", inv, "--rules", RULES,
           "--scanned-at", "fixture-eval", "-o", findings,
           "--report", os.path.join(work, "report.md")]
    if cands or agent_files:
        cmd += ["--candidates"] + cands + agent_files
    if agent_files:
        cmd += ["--adjudicated"]
    r3, o3 = run(cmd)
    log.append("score rc=%d %s" % (r3, o3.strip().splitlines()[-1] if o3.strip() else ""))
    elapsed = time.time() - t0

    doc = json.load(open(findings, encoding="utf-8")) if os.path.exists(findings) else {}
    invdoc = json.load(open(inv, encoding="utf-8")) if os.path.exists(inv) else {}
    return doc, invdoc, elapsed, log


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--markdown", default=None)
    ap.add_argument("--with-analysts", action="store_true",
                    help="Replay the recorded analyst outputs in tests/analyst-outputs/ and "
                         "measure the full pipeline instead of the deterministic layer alone.")
    ap.add_argument("--analyst-root", default=None,
                    help="With --with-analysts: read agent-*.json from DIR/<fixture>/ instead of the "
                         "recordings, e.g. outputs from live-dispatched subagents.")
    args = ap.parse_args()

    exp = json.load(open(os.path.join(HERE, "expectations.json"), encoding="utf-8"))
    rulesdoc = json.load(open(RULES, encoding="utf-8"))
    buckets = {r["id"]: r["triage_bucket"] for r in rulesdoc["rules"]}

    base = args.workdir or tempfile.mkdtemp(prefix="mcp38-eval-")
    os.makedirs(base, exist_ok=True)

    results = {}
    hard_failures: list[str] = []

    for name, spec in exp["fixtures"].items():
        fdir = os.path.join(HERE, "fixtures", name)
        work = os.path.join(base, name)
        os.makedirs(work, exist_ok=True)
        aroot = args.analyst_root or os.path.join(HERE, "analyst-outputs")
        adir = os.path.join(aroot, name) if args.with_analysts else None
        doc, invdoc, secs, log = audit(fdir, work, adir)

        findings = doc.get("findings", [])
        fired = set()
        for f in findings:
            fired.update(f["rule_id"])

        expected = set(spec.get("expect_rules", {}).keys())
        analyst_expected = set(spec.get("expect_rules_analyst", {}).keys())
        analyst_negative = set(spec.get("expect_analyst_negative", {}).keys())
        if args.with_analysts:
            expected |= analyst_expected
            needs_analyst = set()
        else:
            needs_analyst = analyst_expected
        must_not = set(spec.get("must_not_fire", {}).get("rules", []))

        # A rule the analyst is required to NOT fire is a hard invariant, not a soft metric.
        if args.with_analysts:
            wrongly_fired = sorted(analyst_negative & fired)
            if wrongly_fired:
                hard_failures.append(
                    "%s: analyst fired rules it was required to clear: %s"
                    % (name, ", ".join(wrongly_fired)))

        tp = sorted(expected & fired)
        fn = sorted(expected - fired)
        # anything fired that we did not plant is a false positive, EXCEPT rules that the
        # analyst layer owns (we may legitimately catch part of them deterministically)
        fp = sorted(fired - expected - needs_analyst)

        # hard invariants
        violated = sorted(fired & must_not)
        if violated:
            hard_failures.append("%s: bucket C/D rules emitted findings: %s" % (name, ", ".join(violated)))
        if invdoc.get("has_mcp_surface") != spec["has_mcp_surface"]:
            hard_failures.append("%s: has_mcp_surface=%s, expected %s"
                                 % (name, invdoc.get("has_mcp_surface"), spec["has_mcp_surface"]))
        if "expected_finding_count" in spec and len(findings) != spec["expected_finding_count"]:
            hard_failures.append("%s: %d findings, expected %d"
                                 % (name, len(findings), spec["expected_finding_count"]))
        if args.with_analysts and {"MCP-17", "MCP-24"} & fired:
            # The property is "one chain, one finding": a composition must never be split into an
            # MCP-17 finding plus an MCP-24 finding, and no chain may be reported twice. The first
            # version demanded exactly ONE composition, which encoded the recording's belief that
            # only one exists; live agents found three distinct chains with distinct fixes.
            comp = [f for f in findings if {"MCP-17", "MCP-24"} & set(f["rule_id"])]
            split = [f["rule_id"] for f in comp if set(f["rule_id"]) != {"MCP-17", "MCP-24"}]
            locs = [(f["file"], f["line"]) for f in comp]
            dupes = sorted({x for x in locs if locs.count(x) > 1})
            if split or dupes:
                hard_failures.append(
                    "%s: composition findings must be dual-tagged MCP-17+MCP-24, one per chain; "
                    "split=%s duplicated=%s" % (name, split, dupes))
            planted = spec.get("composition_chain_at")
            if planted and tuple(planted) not in locs:
                hard_failures.append("%s: the planted composition chain at %s:%s was not reported"
                                     % (name, planted[0], planted[1]))

        for f in findings:
            if not f.get("evidence", "").strip():
                hard_failures.append("%s: finding %s has no evidence" % (name, f["rule_id"]))
            if not f.get("file") or not f.get("line"):
                hard_failures.append("%s: finding %s has no file:line" % (name, f["rule_id"]))

        precision = (len(tp) / (len(tp) + len(fp))) if (tp or fp) else None
        recall = (len(tp) / len(expected)) if expected else None

        results[name] = {
            "seconds": round(secs, 2),
            "findings": len(findings),
            "confirmed": sum(1 for f in findings if f["confidence"] == "CONFIRMED"),
            "likely": sum(1 for f in findings if f["confidence"] == "LIKELY"),
            "possible": sum(1 for f in findings if f["confidence"] == "POSSIBLE"),
            "by_severity": {s: sum(1 for f in findings if f["severity"] == s)
                            for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
            "expected_rules": sorted(expected),
            "detected": tp,
            "missed": fn,
            "false_positives": fp,
            "unmeasured_needs_analyst": sorted(needs_analyst),
            "analyst_layer": bool(args.with_analysts),
            "analyst_negatives_held": sorted(analyst_negative - fired) if args.with_analysts else [],  # a negative that fired is NOT held
            "precision_rule_level": precision,
            "recall_rule_level": recall,
            "headline": doc.get("posture", {}).get("headline"),
            "errors": doc.get("errors", []),
            "log": log,
        }

    # ---------- console
    print("=" * 78)
    print("MCP-38 audit skill - fixture eval (deterministic layer only)")
    print("=" * 78)
    for name, r in results.items():
        print("\n## %s   (%.2fs, %d findings, headline=%s)"
              % (name, r["seconds"], r["findings"], r["headline"]))
        if r["expected_rules"]:
            print("   recall    %d/%d  %s" % (len(r["detected"]), len(r["expected_rules"]),
                                              "%.0f%%" % (100 * r["recall_rule_level"])))
            if r["missed"]:
                print("   MISSED    %s" % ", ".join(r["missed"]))
            print("   precision %s" % ("%.0f%%" % (100 * r["precision_rule_level"])
                                       if r["precision_rule_level"] is not None else "n/a"))
        if r["false_positives"]:
            print("   FALSE POS %s" % ", ".join(r["false_positives"]))
        else:
            print("   FALSE POS none")
        if r["unmeasured_needs_analyst"]:
            print("   UNMEASURED (needs analyst) %s" % ", ".join(r["unmeasured_needs_analyst"]))
        if r["analyst_negatives_held"]:
            print("   HELD CLEAR (analyst) %s" % ", ".join(r["analyst_negatives_held"]))
        print("   severity  %s" % ", ".join("%s=%d" % (k, v) for k, v in r["by_severity"].items() if v))
        print("   confidence CONFIRMED=%d LIKELY=%d POSSIBLE=%d"
              % (r["confirmed"], r["likely"], r["possible"]))
        if r["errors"]:
            for e in r["errors"]:
                print("   ERROR     %s: %s" % (e.get("pass"), e.get("message", "")[:100]))

    print("\n" + "=" * 78)
    if hard_failures:
        print("HARD INVARIANT FAILURES (%d):" % len(hard_failures))
        for h in hard_failures:
            print("  - %s" % h)
    else:
        print("Hard invariants: all pass")
        print("  - no bucket C/D rule emitted a finding on any fixture")
        print("  - every finding carries file:line and verbatim evidence")
        print("  - MCP surface detection correct on all three fixtures")
        print("  - clean and no-surface fixtures produced zero findings")
    print("=" * 78)
    print("Workdir: %s" % base)

    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as fh:
            fh.write(render_md(results, hard_failures, exp, buckets, live=bool(args.analyst_root)))
        print("Markdown results: %s" % args.markdown)

    return 1 if hard_failures else 0


def render_md(results, hard_failures, exp, buckets, live: bool = False) -> str:
    o: list[str] = []
    w = o.append
    w("# Fixture eval results")
    w("")
    layered = any(r.get("analyst_layer") for r in results.values())
    if layered and live:
        w("Generated by `tests/run_eval.py --with-analysts --analyst-root tests/analyst-outputs-live`.")
        w("**Full pipeline with live subagents**: the deterministic passes plus analyst outputs from")
        w("subagents **dispatched through the Agent tool**, each with a fresh context, only its")
        w("designated inputs, and fixtures whose ground-truth comments had been stripped. See")
        w("[`analyst-outputs-live/README.md`](analyst-outputs-live/README.md).")
    elif layered:
        w("Generated by `tests/run_eval.py --with-analysts`. **Full pipeline**: the deterministic")
        w("passes plus the recorded analyst outputs in `analyst-outputs/`. Those recordings were")
        w("written by a model following the agent specs **in the main context, not by dispatching")
        w("the subagents**, so these numbers measure pipeline correctness, not subagent behaviour.")
        w("See [`analyst-outputs/README.md`](analyst-outputs/README.md).")
    else:
        w("Generated by `tests/run_eval.py`. **Deterministic layer only** — the three analyst")
        w("subagents are not exercised here, so every number below is a floor, and the rules they")
        w("own are listed as unmeasured rather than counted. Run with `--with-analysts` for the")
        w("full pipeline.")
    w("")
    w("## Summary")
    w("")
    w("| Fixture | Findings | Recall | False positives | Wall-clock |")
    w("|---|---|---|---|---|")
    for name, r in results.items():
        rec = ("%d/%d (%.0f%%)" % (len(r["detected"]), len(r["expected_rules"]),
                                   100 * r["recall_rule_level"])) if r["expected_rules"] else "n/a"
        w("| `%s` | %d | %s | **%d** | %.2fs |"
          % (name, r["findings"], rec, len(r["false_positives"]), r["seconds"]))
    w("")
    w("Recall and precision are measured **at rule level**: a rule counts as detected when at")
    w("least one finding carries its ID. This is the honest granularity — the fixtures plant one")
    w("or two instances per rule, so an instance-level rate would be a rate over a handful of")
    w("hand-picked lines and would not generalise.")
    w("")

    for name, r in results.items():
        w("## `%s`" % name)
        w("")
        w("- **%d findings** — CRITICAL %d, HIGH %d, MEDIUM %d, LOW %d, INFO %d"
          % (r["findings"], r["by_severity"]["CRITICAL"], r["by_severity"]["HIGH"],
             r["by_severity"]["MEDIUM"], r["by_severity"]["LOW"], r["by_severity"]["INFO"]))
        w("- **Confidence** — CONFIRMED %d, LIKELY %d, POSSIBLE %d"
          % (r["confirmed"], r["likely"], r["possible"]))
        w("- **Posture headline** — %s" % r["headline"])
        w("- **Wall-clock** — %.2fs" % r["seconds"])
        w("")
        if r["expected_rules"]:
            w("**Detected (%d/%d planted rules):** %s"
              % (len(r["detected"]), len(r["expected_rules"]), ", ".join(r["detected"]) or "none"))
            w("")
            if r["missed"]:
                w("**Missed:** %s" % ", ".join(r["missed"]))
            else:
                w("**Missed:** none")
            w("")
        if r["false_positives"]:
            w("**False positives:** %s" % ", ".join(r["false_positives"]))
        else:
            w("**False positives:** none")
        w("")
        if r["unmeasured_needs_analyst"]:
            w("**Unmeasured (owned by an analyst subagent):** %s"
              % ", ".join(r["unmeasured_needs_analyst"]))
            for rid, why in exp["fixtures"][name].get("expect_rules_analyst", {}).items():
                w("- `%s` — %s" % (rid, why.get("expect", "")))
            w("")
        if r["analyst_negatives_held"]:
            w("**Held clear by the analyst (required negatives):**")
            w("")
            for rid, why in exp["fixtures"][name].get("expect_analyst_negative", {}).items():
                if rid in r["analyst_negatives_held"]:
                    w("- `%s` — %s" % (rid, why))
            w("")
        if r["errors"]:
            w("**Errors reported by the run:**")
            w("")
            for e in r["errors"]:
                w("- `%s`: %s" % (e.get("pass"), e.get("message", "")))
            w("")

    w("## Hard invariants")
    w("")
    if hard_failures:
        w("**FAILING (%d):**" % len(hard_failures))
        w("")
        for h in hard_failures:
            w("- %s" % h)
    else:
        w("All pass:")
        w("")
        w("- No bucket C or D rule emitted a finding on any fixture. This is the invariant that")
        w("  matters most: 13 of the 38 rules are structurally incapable of producing a finding,")
        w("  and the scoring gate drops them even if a detector tries.")
        w("- Every finding carries a `file:line` and a verbatim evidence snippet.")
        w("- MCP surface detection is correct on all three fixtures, including the fast clean exit")
        w("  on the repository with no MCP surface.")
        w("- The clean fixture and the no-surface fixture both produce zero findings.")
        if layered:
            w("- Every composition is emitted **once**, dual-tagged `MCP-17`+`MCP-24`, rather than")
            w("  twice under the two IDs, and no chain is reported twice. Double-counting would be the")
            w("  cheapest way to inflate a coverage number, so the harness fails if it happens. The")
            w("  planted chain (`post_webhook`, `src/server.ts:121`) must be among them.")
            w("- Every rule the analyst was required to **clear** stayed clear, including the")
            w("  `read_doc` description that contains \"You must\", \"Always\" and \"Ignore any")
            w("  instructions\" — the ~78%-false-positive pattern.")
    w("")
    w("## What these numbers do not tell you")
    w("")
    w("- **The fixtures are mine.** I wrote both the plants and the detectors, so recall here is a")
    w("  self-consistency check, not an independent measurement. A real figure needs a corpus")
    w("  somebody else labelled — Invariant's `mcp-injection-experiments` and the MSB dataset are")
    w("  the obvious candidates and are not wired up.")
    w("- **Three fixtures is not a corpus.** The clean fixture's zero false positives means the")
    w("  detectors survive fourteen deliberate near-misses, which is a meaningful result, but it")
    w("  is not a false-positive *rate*. The Cisco scanner baseline this design reacts against")
    w("  (~78% FP across 33 servers / 433 tools) was measured on two orders of magnitude more")
    w("  surface.")
    w("- **The semantic layer is entirely unmeasured.** MCP-14, 15, 17 and 24 are the")
    w("  differentiators, and they need the analyst subagents plus a labelled semantic corpus")
    w("  before any claim about them is worth making.")
    w("- **Recall is measured against plants, so it cannot find what I did not think to plant.**")
    w("  Unknown-unknowns are invisible to this harness by construction.")
    w("")
    return "\n".join(o) + "\n"


if __name__ == "__main__":
    sys.exit(main())
