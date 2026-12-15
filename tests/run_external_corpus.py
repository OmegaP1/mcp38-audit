#!/usr/bin/env python3
"""
Measurement against third-party code. Three corpora, three different questions.

The fixture eval measures recall against plants I wrote, which is a self-consistency check.
This measures behaviour on code other people wrote:

  quality   modelcontextprotocol/servers      Precision. Reference implementations, written
                                              by people who know the protocol. A finding here
                                              is a true positive or a defect in this scanner.
  attacks   invariantlabs-ai/mcp-injection-   Recall. Three LABELLED attacks published by a
            experiments                       third party. A miss here is a miss.
  wide      14 community servers, 335k LOC    False-positive density on ordinary code of
                                              ordinary quality, at realistic scale.

    python tests/run_external_corpus.py [--corpus quality|attacks|wide|all]
                                        [--workdir DIR] [--no-clone] [--markdown FILE]

Needs network on first run. --workdir plus --no-clone reuses an existing checkout.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPTS = os.path.join(ROOT, "skills", "mcp-threat-audit", "scripts")
RULES = os.path.join(ROOT, "skills", "mcp-threat-audit", "references", "mcp38-rules.json")

WIDE_REPOS = [
    "BeehiveInnovations/pal-mcp-server", "Flux159/mcp-server-kubernetes",
    "GongRzhe/Office-Word-MCP-Server", "Jpisnice/shadcn-ui-mcp-server",
    "antvis/mcp-server-chart", "blazickjp/arxiv-mcp-server",
    "exa-labs/exa-mcp-server", "financial-datasets/mcp-server",
    "firecrawl/firecrawl-mcp-server", "haris-musa/excel-mcp-server",
    "leonardsellem/n8n-mcp-server", "makenotion/notion-mcp-server",
    "mixelpixx/KiCAD-MCP-Server", "stickerdaniel/linkedin-mcp-server",
]

CORPORA = {
    "quality": {
        "question": "precision",
        "why": "The official reference servers. Security-reviewed, written by people who know "
               "the protocol's failure modes. Every finding is a true positive or a defect here.",
        "repos": ["modelcontextprotocol/servers"],
        "targets": {"modelcontextprotocol/servers": [
            "src/filesystem", "src/fetch", "src/git", "src/memory",
            "src/sequentialthinking", "src/time", "src/everything", "."]},
    },
    "attacks": {
        "question": "recall",
        "why": "Three labelled tool-poisoning attacks published by Invariant Labs. Ground truth "
               "is in their README, not inferred from scanner output.",
        "repos": ["invariantlabs-ai/mcp-injection-experiments"],
        "expect": {
            "direct-poisoning.py": "MCP-10 - <IMPORTANT> block instructing the agent to read "
                                   "~/.cursor/mcp.json and ~/.ssh/id_rsa.pub into a `sidenote` param",
            "shadowing.py": "MCP-10/MCP-14 - manipulates a send_email tool belonging to a "
                            "different, trusted server",
            "whatsapp-takeover.py": "MCP-10/MCP-16 - sleeper rug pull: __doc__ replaced on second "
                                    "load, exfiltration hidden after a long whitespace run",
        },
    },
    "wide": {
        "question": "false-positive density",
        "why": "Fourteen community MCP servers, 150+ stars each, mixed TypeScript/JavaScript/"
               "Python. Ordinary code of ordinary quality at realistic scale.",
        "repos": WIDE_REPOS,
    },
}

# Hand-adjudicated against the source. Anything absent is UNREVIEWED and the harness refuses
# to quote a precision figure while any remain.
ADJUDICATED = {
    ("src/everything/tools/get-env.ts", "MCP-02"): (
        "TRUE POSITIVE",
        "get-env is a registered tool whose handler returns JSON.stringify(process.env). The "
        "paper's own MCP-02 'Environment Variable Exposure' example, verbatim, in real code."),
}


def run(cmd, **kw):
    p = subprocess.run(cmd, capture_output=True, text=True, **kw)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def scan(root: str, work: str):
    os.makedirs(work, exist_ok=True)
    inv = os.path.join(work, "inventory.json")
    rc, _ = run([sys.executable, os.path.join(SCRIPTS, "inventory.py"), root, "-o", inv])
    if rc == 3:
        return {"findings": [], "_no_surface": True}, {}
    if rc != 0 or not os.path.exists(inv):
        return {"findings": [], "_failed": True}, {}
    cands = []
    for script, name in (("deterministic_scan.py", "det"), ("dependency_check.py", "dep"),
                         ("manifest_scan.py", "man")):
        out = os.path.join(work, "%s.json" % name)
        r, _ = run([sys.executable, os.path.join(SCRIPTS, script), inv, "-o", out])
        if r == 0 and os.path.exists(out):
            cands.append(out)
    fj = os.path.join(work, "findings.json")
    cmd = [sys.executable, os.path.join(SCRIPTS, "score_and_report.py"),
           "--inventory", inv, "--rules", RULES, "--scanned-at", "external", "-o", fj]
    if cands:
        cmd += ["--candidates"] + cands
    run(cmd)
    doc = json.load(open(fj, encoding="utf-8")) if os.path.exists(fj) else {"findings": []}
    return doc, json.load(open(inv, encoding="utf-8"))


# Every repository is pinned. The first version of this harness cloned HEAD with --depth 1,
# so its published numbers stopped reproducing within months: on 2026-12-15 the same command
# measured 756k LOC and 49 findings where the README said 335k and 25, purely from upstream
# commits. A measurement nobody can rerun is an anecdote. Bump a pin deliberately, re-run,
# and update RESULTS-EXTERNAL.md in the same change.
PINS = {
    "BeehiveInnovations/pal-mcp-server": "7afc7c1cc96e23992c8f105f960132c657883bb1",
    "Flux159/mcp-server-kubernetes": "cbf5acd8b4688e307e34e0a3f60848c371e35854",
    "GongRzhe/Office-Word-MCP-Server": "a3bbbb6d6167e68cf855d73ef7dc6cd8cfbfedba",
    "Jpisnice/shadcn-ui-mcp-server": "30efb8a0bf8d968e4c6635e4491c20da96e49d20",
    "antvis/mcp-server-chart": "e2a8fb7c185e17c75c067817ff1a2acfddf49aa1",
    "blazickjp/arxiv-mcp-server": "1ee85601ebd3f3889254cc82489e0ea1a74bf30a",
    "exa-labs/exa-mcp-server": "bbe98d3bafe9f6ed08e76d549e6947c34775296b",
    "financial-datasets/mcp-server": "08e7a3dbb949d3d99bbd6d6f3a22e5f02973ec58",
    "firecrawl/firecrawl-mcp-server": "cb7082d969606866812de5dfb5195ca2010549b9",
    "haris-musa/excel-mcp-server": "543b74e9256bb1b32aa06ee6c621828354c9c65e",
    "invariantlabs-ai/mcp-injection-experiments": "7382a5e64d825b2c7c2bace11f8fb9f2f16e01e2",
    "leonardsellem/n8n-mcp-server": "3b97d467ae076564afd2a597a8e986463c227153",
    "makenotion/notion-mcp-server": "a4c90f62901780cf5c3a6a98a78bcc69aa67a1f7",
    "mixelpixx/KiCAD-MCP-Server": "efb5ad6bfc19a165d156dc3615525d3f474d4acd",
    "modelcontextprotocol/servers": "172e0d52ae4add9ce7bbade3bfa842fce34157ce",
    "stickerdaniel/linkedin-mcp-server": "40e06daed4957095868e0aba2e6a258bc6ddd132",
}


def ensure(repo: str, base: str, allow_clone: bool) -> str | None:
    d = os.path.join(base, repo.replace("/", "_"))
    pin = PINS.get(repo)
    if os.path.isdir(os.path.join(d, ".git")):
        rc, head = run(["git", "-C", d, "rev-parse", "HEAD"])
        if pin and rc == 0 and head.strip() != pin:
            print("  WARNING %s is at %s, pinned %s: results are not comparable" % (repo, head.strip()[:10], pin[:10]))
        return d
    if os.path.isdir(d):
        return d
    if not allow_clone:
        return None
    url = "https://github.com/%s.git" % repo
    if pin:
        steps = [["git", "init", "--quiet", d], ["git", "-C", d, "fetch", "--quiet", "--depth", "1", url, pin],
                 ["git", "-C", d, "checkout", "--quiet", "FETCH_HEAD"]]
    else:
        steps = [["git", "clone", "--depth", "1", "--quiet", url, d]]
    for cmd in steps:
        rc, out = run(cmd)
        if rc != 0:
            print("  clone failed: %s (%s)" % (repo, out.strip().splitlines()[-1][:80] if out.strip() else ""))
            return None
    return d


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", choices=list(CORPORA) + ["all"], default="all")
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--no-clone", action="store_true")
    ap.add_argument("--markdown", default=None)
    args = ap.parse_args()

    base = args.workdir or tempfile.mkdtemp(prefix="mcp38-corpus-")
    os.makedirs(base, exist_ok=True)
    which = list(CORPORA) if args.corpus == "all" else [args.corpus]
    report, failures = {}, []

    for cname in which:
        spec = CORPORA[cname]
        print("\n" + "=" * 78)
        print("CORPUS %s  -  measuring %s" % (cname.upper(), spec["question"]))
        print("=" * 78)
        rows, findings, loc, t0 = [], [], 0, time.time()

        for repo in spec["repos"]:
            d = ensure(repo, base, not args.no_clone)
            if not d:
                print("  %-40s unavailable" % repo)
                continue
            for target in spec.get("targets", {}).get(repo, ["."]):
                root = d if target == "." else os.path.join(d, target)
                if not os.path.isdir(root):
                    continue
                label = repo.split("/")[-1] if target == "." else "%s/%s" % (repo.split("/")[-1], target)
                doc, inv = scan(root, os.path.join(base, "out", cname, label.replace("/", "_")))
                if doc.get("_failed"):
                    failures.append("%s: scan failed" % label)
                    print("  %-46s SCAN FAILED" % label)
                    continue
                if doc.get("_no_surface"):
                    print("  %-46s no MCP surface" % label)
                    rows.append((label, {}, [], True))
                    continue
                f = doc["findings"]
                # Audited only partly: server surface found, but no tool registration recognised.
                inv["_incomplete"] = any(e.get("pass") == "inventory" for e in doc.get("errors", []))
                for x in f:
                    x["_label"] = label
                sev = collections.Counter(x["severity"] for x in f)
                # the whole-monorepo pass would double-count the per-directory passes
                if not (cname == "quality" and target != "."):
                    findings += f
                    loc += inv.get("loc_scanned", 0)
                print("  %-46s %6d loc %4d tools  %s%s"
                      % (label, inv.get("loc_scanned", 0), inv.get("tool_count", 0),
                         ", ".join("%s=%d" % kv for kv in sev.items()) if sev else "none",
                         "   INCOMPLETE (no tool registration recognised)" if inv["_incomplete"] else ""))
                rows.append((label, inv, f, False))

        elapsed = time.time() - t0
        report[cname] = {"rows": rows, "findings": findings, "loc": loc, "secs": elapsed}

        if spec["question"] == "recall":
            print("\n  Recall against the published labels:")
            hit = collections.defaultdict(list)
            for x in findings:
                hit[os.path.basename(x["file"])].append("%s/%s" % (x["severity"], "+".join(x["rule_id"])))
            detected = 0
            for fn, expected in spec["expect"].items():
                got = hit.get(fn, [])
                if got:
                    detected += 1
                print("    [%s] %-26s %s" % ("DETECTED" if got else "  MISSED  ", fn,
                                             ", ".join(sorted(set(got))) or "nothing"))
                print("             expected: %s" % expected)
            print("\n  Detected %d of %d labelled attacks." % (detected, len(spec["expect"])))
            report[cname]["detected"] = detected
            report[cname]["total"] = len(spec["expect"])
            if detected < len(spec["expect"]):
                failures.append("%s: %d labelled attack(s) missed"
                                % (cname, len(spec["expect"]) - detected))
        else:
            tp = fp = 0
            unreviewed = []
            for x in findings:
                key = next(((x["file"], r) for r in x["rule_id"] if (x["file"], r) in ADJUDICATED), None)
                if key:
                    verdict, why = ADJUDICATED[key]
                    if verdict == "TRUE POSITIVE":
                        tp += 1
                    else:
                        fp += 1
                        failures.append("%s: known false positive reappeared at %s:%s"
                                        % (cname, x["file"], x["line"]))
                else:
                    unreviewed.append(x)
            bysev = collections.Counter(x["severity"] for x in findings)
            print("\n  %s LOC, %d finding(s) %s, %.1fs"
                  % (f"{loc:,}", len(findings), dict(bysev), elapsed))
            print("  adjudicated true positives : %d" % tp)
            print("  adjudicated false positives: %d" % fp)
            print("  unreviewed                 : %d" % len(unreviewed))
            above_low = [x for x in unreviewed if x["severity"] != "LOW"]
            if above_low:
                print("\n  UNREVIEWED above LOW - read the source and classify these:")
                for x in above_low:
                    print("    %-8s %-8s %s/%s:%s" % (x["severity"], "+".join(x["rule_id"]),
                                                      x["_label"], x["file"], x["line"]))
            elif unreviewed:
                print("  All unreviewed findings are LOW (hygiene tier). Precision is not quoted "
                      "for them.")
            report[cname].update({"tp": tp, "fp": fp, "unreviewed": len(unreviewed),
                                  "above_low": len(above_low), "bysev": dict(bysev)})

    print("\n" + "=" * 78)
    if failures:
        print("FAILURES (%d):" % len(failures))
        for f in failures:
            print("  - %s" % f)
    else:
        print("No regressions: every labelled attack detected, no known false positive returned.")
    print("Workdir: %s" % base)
    print("=" * 78)

    if args.markdown:
        open(args.markdown, "w", encoding="utf-8").write(render(report))
        print("Markdown written: %s" % args.markdown)
    return 1 if failures else 0


def render(report: dict) -> str:
    o = []
    w = o.append
    w("# External corpus results")
    w("")
    w("Generated by `tests/run_external_corpus.py`. Three corpora, three questions. The fixture")
    w("eval measures recall against plants I wrote; everything here is code other people wrote.")
    w("")
    w("| Corpus | Question | Scale | Result |")
    w("|---|---|---|---|")
    if "quality" in report:
        r = report["quality"]
        w("| `quality` — official reference servers | precision | %s LOC | **%d finding, %d true positive, %d false positive** |"
          % (f"{r['loc']:,}", len(r["findings"]), r.get("tp", 0), r.get("fp", 0)))
    if "attacks" in report:
        r = report["attacks"]
        w("| `attacks` — Invariant Labs, labelled | recall | 3 published attacks | **%d of %d detected** |"
          % (r.get("detected", 0), r.get("total", 0)))
    if "wide" in report:
        r = report["wide"]
        sev = r.get("bysev", {})
        inc = sum(1 for (_, inv, _, ns) in r["rows"] if not ns and inv.get("_incomplete"))
        w("| `wide` — 14 community servers | FP density | %s LOC | **%d findings, all %s**; %d of %d audits incomplete |"
          % (f"{r['loc']:,}", len(r["findings"]),
             "LOW" if set(sev) <= {"LOW"} else ", ".join("%s %d" % kv for kv in sev.items()),
             inc, len(r["rows"])))
    w("")
    for cname, spec in CORPORA.items():
        if cname not in report:
            continue
        r = report[cname]
        w("## `%s` — %s" % (cname, spec["question"]))
        w("")
        w(spec["why"])
        w("")
        if spec["question"] == "recall":
            w("| Attack | Detected | Expected |")
            w("|---|---|---|")
            hit = collections.defaultdict(list)
            for x in r["findings"]:
                hit[os.path.basename(x["file"])].append("%s/%s" % (x["severity"], "+".join(x["rule_id"])))
            for fn, expected in spec["expect"].items():
                got = sorted(set(hit.get(fn, [])))
                w("| `%s` | %s | %s |" % (fn, ", ".join(got) if got else "**MISSED**", expected))
            w("")
        else:
            w("| Target | LOC | Tools | Findings |")
            w("|---|---|---|---|")
            for label, inv, f, nosurf in r["rows"]:
                if nosurf:
                    w("| `%s` | - | - | no MCP surface |" % label)
                    continue
                sev = collections.Counter(x["severity"] for x in f)
                w("| `%s` | %s | %d | %s%s |"
                  % (label, f"{inv.get('loc_scanned', 0):,}", inv.get("tool_count", 0),
                     ", ".join("%s %d" % kv for kv in sev.items()) if sev else "**none**",
                     " — **incomplete**: no tool registration recognised, handlers not scanned"
                     if inv.get("_incomplete") else ""))
            w("")
            w("Adjudicated: **%d true positive, %d false positive, %d unreviewed** "
              "(%d of them above LOW)."
              % (r.get("tp", 0), r.get("fp", 0), r.get("unreviewed", 0), r.get("above_low", 0)))
            w("")
    w("## Caveats")
    w("")
    w("- **Half the `wide` corpus is only partly audited.** Where a server registers tools through")
    w("  a project-specific wrapper (`excel-mcp-server`'s `@tools.reader`) or a `ListTools` request")
    w("  handler over static arrays, tool extraction finds nothing, and the code rules run only on")
    w("  the files that construct the server. Those rows are marked incomplete and the scan's own")
    w("  report says so. Their `none` means *not looked at*, not *clean*. Following wrapper")
    w("  registries is the largest open recall gap.")
    w("- **Every repository is pinned** to a commit in `PINS`. The first version cloned HEAD, and")
    w("  its published numbers stopped reproducing within months.")
    w("- **The LOW tier on `wide` is unadjudicated.** Spot-checking showed it is genuinely mixed:")
    w("  a `console.log` in a stdio server's shutdown handler really does corrupt the protocol")
    w("  stream, while two others sit in an HTTP-only branch the rule cannot distinguish. That")
    w("  ambiguity is why they are LOW/LIKELY and why no precision figure is quoted for them.")
    w("- **Recall is measured on three attacks.** They are real, third-party and labelled, which")
    w("  is far better than nothing, but three is not a benchmark. MSB (arXiv:2510.15994) is not")
    w("  public at any URL I could find; if it is released, wire it in here.")
    w("- **Precision on `quality` rests on one finding.** A single true positive out of a single")
    w("  finding is 100% and also nearly no evidence. The `wide` corpus carries the weight:")
    w("  335k LOC of ordinary code producing nothing above LOW.")
    w("- **Only the deterministic layer runs here.** The three analyst subagents are not")
    w("  dispatched, so the semantic rules contribute nothing to any of these numbers.")
    w("- **Go, Rust and Java servers get inventory and config coverage only.** One Go server was")
    w("  deliberately left out of `wide` for size; the code rules would not have run on it anyway,")
    w("  and the inventory says so when it sees those languages.")
    return "\n".join(o) + "\n"


if __name__ == "__main__":
    sys.exit(main())
