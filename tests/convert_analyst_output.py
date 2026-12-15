#!/usr/bin/env python3
"""Convert a live analyst subagent's native output into the candidate file score_and_report reads.

This is the conversion SKILL.md tells the orchestrator to perform, made executable so that
live-dispatched runs and the recordings go through the identical scoring path:

  - code analyst        `adjudications[]`, decision confirm -> candidate; drop -> dropped
  - manifest analyst    `assessments[]`,   decision flag    -> candidate; clear -> cleared
  - composition analyst `compositions[]`   every entry      -> candidate

"Drop every drop/clear entry - a dropped candidate must not survive into the report by
another route." Those entries are kept under `dropped`/`cleared`, which the scorer ignores,
so the reasoning behind each negative stays inspectable.

Usage:
  python tests/convert_analyst_output.py --kind code native.json -o agent-code.json
"""
import argparse
import json


def to_candidate(entry: dict, kind: str) -> dict:
    loc = entry.get("candidate", entry)
    rid = loc["rule_id"]
    rid = rid if isinstance(rid, list) else [rid]
    return {
        "rule_id": rid,
        "confidence_hint": entry["confidence"],
        "file": loc["file"],
        "line": loc["line"],
        "evidence": entry["evidence"],
        "why": entry["why"],
        "fix": entry["fix"],
        "scoring": entry["scoring"],
        "detector": "mcp-%s-analyst/live_%s" % (kind, "+".join(rid)),
        "false_positive_check": entry.get("false_positive_check", "") or entry.get("trace", ""),
        "references": ["MCP-38 Sec.4/%s" % r for r in rid],
    }


def convert(doc: dict, kind: str) -> dict:
    out = {"_analyst": "mcp-%s-analyst, dispatched live through the Agent tool (fresh context)" % kind,
           "candidates": [], "dropped": [], "cleared": [], "notes": doc.get("notes", []),
           "skipped_preconditions": [], "errors": []}
    if kind == "code":
        for a in doc.get("adjudications", []):
            (out["candidates"].append(to_candidate(a, kind)) if a["decision"] == "confirm"
             else out["dropped"].append({"candidate": a["candidate"], "reason": a.get("reason", "")}))
    elif kind == "manifest":
        for a in doc.get("assessments", []):
            (out["candidates"].append(to_candidate(a, kind)) if a["decision"] == "flag"
             else out["cleared"].append({"line": a.get("line"), "rule_id": a.get("rule_id"), "reason": a.get("reason", "")}))
    elif kind == "composition":
        out["capability_map"] = doc.get("capability_map", [])
        for a in doc.get("compositions", []):
            out["candidates"].append(to_candidate(a, kind))
    else:
        raise SystemExit("unknown kind: %s" % kind)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("native")
    ap.add_argument("--kind", required=True, choices=["code", "manifest", "composition"])
    ap.add_argument("-o", "--out", required=True)
    a = ap.parse_args()
    with open(a.native, encoding="utf-8") as fh:
        doc = convert(json.load(fh), a.kind)
    with open(a.out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, ensure_ascii=False)
    print("%s: %d candidate(s), %d dropped, %d cleared" % (a.kind, len(doc["candidates"]), len(doc["dropped"]), len(doc["cleared"])))


if __name__ == "__main__":
    main()
