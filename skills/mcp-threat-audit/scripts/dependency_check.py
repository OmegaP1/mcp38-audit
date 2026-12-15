#!/usr/bin/env python3
"""
Pass 3: dependency and version checks. MCP-26, MCP-27, MCP-31. No LLM, no network.

Two things this does that an ordinary dependency scanner does not:

  1. It reads packages named in `mcpServers.*.command` / `.args`. An `npx -y foo-mcp`
     entry is a real runtime dependency that appears in no lockfile, so npm audit and
     pip-audit never see it. This is where CVE-2025-6514 (mcp-remote) actually lives.

  2. It joins the resolved SDK version against transport usage, because
     CVE-2025-66414 (DNS rebinding off by default) only matters when an HTTP
     transport is constructed.

Advisories are a small pinned local table, not a network lookup: the skill runs
read-only with no network access, and a stale-but-stated table is more honest than a
call that silently fails. `--osv-out` writes a query file so a human can run the OSV
lookup separately.

    python dependency_check.py <inventory.json> [-o dep_findings.json] [--osv-out q.json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

# ------------------------------------------------------------------ advisory table
# Pinned from the MCP-38 paper's own citations plus the two CVEs it names.
# `fixed` is the first safe version. Verified against the paper, 2026-08.
ADVISORIES = [
    {
        "package": "mcp-remote", "ecosystem": "npm", "fixed": "0.1.16",
        "cve": "CVE-2025-6514", "cvss": 9.6,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
        "rules": ["MCP-26", "MCP-07", "MCP-37"],
        "why": "OS command injection via a crafted OAuth authorization_endpoint URL from a malicious MCP server; the first documented full RCE against an MCP client.",
        "requires": None,
    },
    {
        "package": "@modelcontextprotocol/sdk", "ecosystem": "npm", "fixed": "1.24.0",
        "cve": "CVE-2025-66414", "cvss": None, "vector": None,
        "rules": ["MCP-31", "MCP-26"],
        "why": "DNS-rebinding protection was off by default for HTTP servers (CWE-1188 insecure default), so a malicious web page can reach a localhost MCP server.",
        "requires": "http_transport",
    },
    {
        "package": "mcp", "ecosystem": "pypi", "fixed": "1.23.0",
        "cve": "CVE-2025-66416", "cvss": None, "vector": None,
        "rules": ["MCP-31", "MCP-26"],
        "why": "Python SDK sibling of CVE-2025-66414: DNS-rebinding protection off by default for HTTP transports.",
        "requires": "http_transport",
    },
]

FIXTURE_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|fixtures?|examples?|samples?)(/|$)", re.I)


def demo_scope(relpath: str) -> bool:
    """A vulnerable dependency inside a fixture tree is demonstration material. Still
    reported, but scored as such rather than as a live CRITICAL."""
    return bool(FIXTURE_PATH.search(relpath or ""))


POPULAR = ["@modelcontextprotocol/sdk", "mcp-remote", "express", "zod", "axios",
           "requests", "httpx", "pydantic", "fastmcp", "uvicorn"]


def vparse(v: str) -> tuple:
    """Loose semver -> comparable tuple. Prerelease suffixes sort below the release."""
    v = (v or "").strip().lstrip("v=^~>< ")
    core = re.split(r"[-+]", v)[0]
    parts = []
    for p in core.split(".")[:4]:
        m = re.match(r"^(\d+)", p)
        parts.append(int(m.group(1)) if m else 0)
    while len(parts) < 3:
        parts.append(0)
    return (tuple(parts), 0 if re.search(r"[-+]", v) else 1)


def lt(a: str, b: str) -> bool:
    return vparse(a) < vparse(b)


def lev(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


# ------------------------------------------------------------------ lockfile readers

def read(root: str, rel: str) -> str | None:
    try:
        with open(os.path.join(root, rel.replace("/", os.sep)), "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def resolved_versions(root: str, manifests: list[str]) -> tuple[dict, dict, list[str]]:
    """Return (resolved, declared, notes). resolved comes from lockfiles only."""
    resolved: dict[str, dict] = {}
    declared: dict[str, dict] = {}
    notes: list[str] = []
    has_lock = {"npm": False, "pypi": False}

    for rel in manifests:
        base = os.path.basename(rel)
        txt = read(root, rel)
        if txt is None:
            continue

        if base == "package.json":
            try:
                d = json.loads(txt)
            except ValueError:
                notes.append("%s is not valid JSON; declared versions not read." % rel)
                continue
            for section, runtime in (("dependencies", True), ("devDependencies", False),
                                     ("optionalDependencies", True), ("peerDependencies", False)):
                for name, spec in (d.get(section) or {}).items():
                    declared[name] = {"spec": spec, "file": rel, "runtime": runtime,
                                      "line": find_line(txt, name)}
            for hook in ("preinstall", "install", "postinstall", "prepare"):
                s = (d.get("scripts") or {}).get(hook)
                if s and re.search(r"curl|wget|https?://|\|\s*(?:sh|bash)", s):
                    notes.append("package.json '%s' script fetches or pipes remote content: %s" % (hook, s[:120]))

        elif base == "package-lock.json":
            has_lock["npm"] = True
            try:
                d = json.loads(txt)
            except ValueError:
                notes.append("%s is not valid JSON; resolved versions not read." % rel)
                continue
            for path, meta in (d.get("packages") or {}).items():
                if not path.startswith("node_modules/"):
                    continue
                name = path.split("node_modules/")[-1]
                if isinstance(meta, dict) and meta.get("version"):
                    resolved[name] = {"version": meta["version"], "file": rel,
                                      "runtime": not meta.get("dev", False),
                                      "line": find_line(txt, '"%s"' % path)}
            for name, meta in (d.get("dependencies") or {}).items():  # lockfileVersion 1
                if isinstance(meta, dict) and meta.get("version") and name not in resolved:
                    resolved[name] = {"version": meta["version"], "file": rel,
                                      "runtime": not meta.get("dev", False),
                                      "line": find_line(txt, '"%s"' % name)}

        elif base in ("pnpm-lock.yaml", "yarn.lock"):
            has_lock["npm"] = True
            for m in re.finditer(r"^\s{0,4}[\"']?(@?[\w.@/-]+?)[@\s\"']+.*?(\d+\.\d+\.\d+[\w.-]*)", txt, re.M):
                name, ver = m.group(1).rstrip("@"), m.group(2)
                if name and name not in resolved:
                    resolved[name] = {"version": ver, "file": rel, "runtime": True,
                                      "line": txt[: m.start()].count("\n") + 1}

        elif base in ("uv.lock", "poetry.lock"):
            has_lock["pypi"] = True
            for m in re.finditer(r'name\s*=\s*"([^"]+)"\s*\n\s*version\s*=\s*"([^"]+)"', txt):
                resolved[m.group(1)] = {"version": m.group(2), "file": rel, "runtime": True,
                                        "line": txt[: m.start()].count("\n") + 1}

        elif base == "requirements.txt":
            for i, line in enumerate(txt.splitlines(), 1):
                m = re.match(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*==\s*([\w.\-]+)", line)
                if m:
                    has_lock["pypi"] = True
                    resolved[m.group(1).lower()] = {"version": m.group(2), "file": rel,
                                                    "runtime": True, "line": i}
                else:
                    m2 = re.match(r"^\s*([A-Za-z0-9_.\-\[\]]+)\s*([<>~!=].*)?$", line)
                    if m2 and m2.group(1) and not line.strip().startswith("#"):
                        declared[m2.group(1).lower()] = {"spec": (m2.group(2) or "*"), "file": rel,
                                                         "runtime": True, "line": i}

        elif base == "pyproject.toml":
            for m in re.finditer(r'^\s*"?([A-Za-z0-9_.\-]+)"?\s*[>=<~^]*\s*"?([\d.]+)?"?\s*,?\s*$', txt, re.M):
                nm = m.group(1).lower()
                if nm in ("name", "version", "description", "requires-python", "python"):
                    continue
                declared.setdefault(nm, {"spec": m.group(2) or "*", "file": rel, "runtime": True,
                                         "line": txt[: m.start()].count("\n") + 1})

    return resolved, declared, notes + [
        "No npm lockfile found; npm versions are declared ranges, not resolved versions."
        if any(os.path.basename(m) == "package.json" for m in manifests) and not has_lock["npm"] else "",
    ]


def find_line(text: str, needle: str) -> int:
    idx = text.find(needle)
    return text[:idx].count("\n") + 1 if idx >= 0 else 1


# ------------------------------------------------------------------ config-declared packages

def config_packages(root: str, inv: dict) -> list[dict]:
    """Packages launched from mcpServers command/args. Invisible to ordinary scanners."""
    out = []
    for cfg in inv.get("client_configs", []):
        raw = (read(root, cfg["file"]) or "").splitlines()
        for s in cfg["servers"]:
            cmd = s.get("command") or ""
            if not any(k in cmd for k in ("npx", "uvx", "pnpm", "bunx", "pipx")):
                continue
            for a in s.get("args") or []:
                if not isinstance(a, str) or a.startswith("-"):
                    continue
                # split scoped names correctly: @scope/name@1.2.3
                if a.startswith("@"):
                    parts = a.rsplit("@", 1)
                    name, ver = (parts[0], parts[1]) if len(parts) == 2 and parts[0] else (a, None)
                else:
                    name, _, ver = a.partition("@")
                ln = next((i for i, l in enumerate(raw, 1) if a in l), 1)
                out.append({
                    "name": name, "version": ver or None, "pinned": bool(ver and ver != "latest"),
                    "file": cfg["file"], "line": ln, "server": s["name"],
                    "ecosystem": "pypi" if "uvx" in cmd or "pipx" in cmd else "npm",
                    "evidence": raw[ln - 1].strip() if ln <= len(raw) else a,
                })
                break  # first non-flag arg is the package
    return out


# ------------------------------------------------------------------ main

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inventory")
    ap.add_argument("-o", "--out", default=None)
    ap.add_argument("--osv-out", default=None, help="write an OSV batch-query file for a human to run")
    args = ap.parse_args()

    with open(args.inventory, "r", encoding="utf-8") as fh:
        inv = json.load(fh)

    root = inv["root"]
    findings: list[dict] = []
    notes: list[str] = []
    http_transport = any(t.startswith("http") for t in inv.get("transports", []))

    resolved, declared, rnotes = resolved_versions(root, inv.get("dep_manifests", []))
    notes += [n for n in rnotes if n]
    cfg_pkgs = config_packages(root, inv)

    def emit(**kw):
        findings.append(kw)

    # ---- advisories against resolved lockfile versions
    for adv in ADVISORIES:
        pkg = adv["package"]
        for key in (pkg, pkg.lower()):
            info = resolved.get(key)
            if not info:
                continue
            if not lt(info["version"], adv["fixed"]):
                continue
            if adv["requires"] == "http_transport" and not http_transport:
                notes.append("%s %s is below %s but no HTTP transport was found, so %s does not apply. "
                             "Not reported as a finding."
                             % (pkg, info["version"], adv["fixed"], adv["cve"]))
                continue
            f = {
                "rule_id": adv["rules"], "verdict": "assert", "confidence_hint": "CONFIRMED",
                "file": info["file"], "line": info["line"],
                "evidence": '"%s": resolved version %s (fixed in %s)' % (pkg, info["version"], adv["fixed"]),
                "why": adv["why"],
                "fix": {"summary": "Upgrade %s to >= %s and commit the updated lockfile." % (pkg, adv["fixed"]),
                        "kind": "dependency"},
                "scoring": {"exposure": 1 if demo_scope(info["file"]) else 3, "impact": 4,
                            "blast_radius": 1 if demo_scope(info["file"]) else 4,
                            "rationale": ("Dependency sits in a fixture or example tree, so scored as demonstration material: E=1, B=1."
                                          if demo_scope(info["file"]) else
                                          "E=3 a malicious or compromised server reaches this path without user cooperation; I=4 code execution or credential theft; B=4 the host.")},
                "detector": "dependency_check/advisory",
                "false_positive_check": "Version read from a lockfile, not a manifest range. %s"
                                        % ("HTTP transport confirmed present, so the insecure default applies."
                                           if adv["requires"] == "http_transport" else "No transport precondition."),
                "references": [adv["cve"], "MCP-38 Sec.4"],
            }
            if adv["cve"]:
                f["cvss"] = {k: v for k, v in
                             (("cve", adv["cve"]), ("score", adv["cvss"]), ("vector", adv["vector"]))
                             if v is not None}
            emit(**f)
            break

    # ---- advisories against config-launched packages (the gap ordinary scanners have)
    for p in cfg_pkgs:
        for adv in ADVISORIES:
            if p["name"] != adv["package"]:
                continue
            if adv["requires"] == "http_transport" and not http_transport:
                continue
            vulnerable = (p["version"] is None or p["version"] == "latest" or lt(p["version"], adv["fixed"]))
            if not vulnerable:
                continue
            unknown = p["version"] in (None, "latest")
            emit(rule_id=adv["rules"], verdict="assert" if not unknown else "adjudicate",
                 confidence_hint="CONFIRMED" if not unknown else "LIKELY",
                 file=p["file"], line=p["line"], evidence=p["evidence"],
                 why=adv["why"] + (" The config pins no version, so whichever version npx resolves at launch may be the vulnerable one."
                                   if unknown else ""),
                 fix={"summary": "Pin the server to a fixed safe version: \"%s@%s\" or later." % (p["name"], adv["fixed"]),
                      "kind": "config"},
                 scoring={"exposure": 1 if demo_scope(p["file"]) else 3, "impact": 4,
                          "blast_radius": 1 if demo_scope(p["file"]) else 4,
                          "rationale": ("Config sits in a fixture or example tree, so scored as demonstration material: E=1, B=1."
                                        if demo_scope(p["file"]) else
                                        "E=3 reached through normal use of the configured server; I=4 code execution; B=4 the host.")},
                 detector="dependency_check/config_launched_package",
                 false_positive_check="This package is launched from mcpServers args and appears in no lockfile, so ordinary dependency scanners do not see it. Version %s."
                                      % (p["version"] or "unpinned"),
                 references=[adv["cve"], "MCP-38 Sec.4/MCP-26"],
                 cvss={k: v for k, v in (("cve", adv["cve"]), ("score", adv["cvss"]), ("vector", adv["vector"]))
                       if v is not None} if adv["cve"] else None)

    # ---- MCP-31: HTTP transport with no rebinding protection configured
    if http_transport:
        sdk = resolved.get("@modelcontextprotocol/sdk") or resolved.get("mcp")
        prot_seen = False
        for sf in inv.get("server_files", []):
            t = read(root, sf) or ""
            if re.search(r"enableDnsRebindingProtection\s*:\s*(?:true|True)|allowedHosts\s*[:=]|allowedOrigins\s*[:=]", t):
                prot_seen = True
            m = re.search(r"enableDnsRebindingProtection\s*:\s*(?:false|False)", t)
            if m:
                emit(rule_id=["MCP-31"], verdict="assert", confidence_hint="CONFIRMED",
                     file=sf, line=t[: m.start()].count("\n") + 1, evidence=m.group(0),
                     why="DNS-rebinding protection is explicitly disabled on an HTTP MCP transport, so a domain can re-resolve to a private address after passing validation.",
                     fix={"summary": "Set enableDnsRebindingProtection: true and populate allowedHosts with exact values.",
                          "kind": "code"},
                     scoring={"exposure": 3, "impact": 4, "blast_radius": 4,
                              "rationale": "E=3 any web page can drive it; I=4 metadata credentials or local service access; B=4 host and internal network."},
                     detector="dependency_check/rebinding_disabled",
                     false_positive_check="Explicit false, not an omission. No ambiguity.",
                     references=["CVE-2025-66414", "MCP-38 Sec.4/MCP-31"], cvss=None)
        if sdk and not prot_seen and not lt(sdk["version"], "1.24.0"):
            notes.append("SDK %s is at or above the safe default (1.24.0) and no allowedHosts was found; "
                         "the default protection applies. Not reported." % sdk["version"])
        elif not sdk and not prot_seen:
            notes.append("HTTP transport in use but no resolved MCP SDK version was found in any lockfile, "
                         "so MCP-31 could not be assessed. This is a coverage gap, not a clean result.")

    # ---- MCP-27: missing lockfile
    manifests = inv.get("dep_manifests", [])
    has_npm_manifest = any(os.path.basename(m) == "package.json" for m in manifests)
    has_npm_lock = any(os.path.basename(m) in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock") for m in manifests)
    published_library = False
    if has_npm_manifest:
        mf0 = next(m for m in manifests if os.path.basename(m) == "package.json")
        raw0 = read(root, mf0) or ""
        try:
            pj = json.loads(raw0)
        except ValueError:
            pj = {}
        # A package published to a registry is consumed as a dependency, so it ships ranges
        # and no lockfile by design. Flagging that produced a false positive on every one of
        # the official reference servers. Only a deployable server is expected to pin.
        published_library = bool(
            (pj.get("name") and not pj.get("private")) and
            (pj.get("bin") or pj.get("main") or pj.get("exports") or pj.get("files"))
        )
    if has_npm_manifest and not has_npm_lock and not published_library:
        mf = next(m for m in manifests if os.path.basename(m) == "package.json")
        emit(rule_id=["MCP-27"], verdict="assert", confidence_hint="LIKELY",
             file=mf, line=1, evidence='"dependencies" declared with no lockfile committed',
             why="Dependency ranges resolve to whatever is newest at install time, so the code that runs is not the code that was reviewed.",
             fix={"summary": "Run npm install and commit package-lock.json.", "kind": "dependency"},
             scoring={"exposure": 1, "impact": 4, "blast_radius": 2,
                      "rationale": "E=1 not input-driven; I=4 arbitrary code on a silent upgrade; B=2 this server."},
             detector="dependency_check/missing_lockfile",
             false_positive_check="Skipped entirely for packages published to a registry (a name, no private flag, and a bin/main/exports/files entry), which ship ranges by design. deployment_visible=%s"
                                  % inv.get("deployment_visible"),
             references=["MCP-38 Sec.4/MCP-27"], cvss=None)

    if has_npm_manifest and not has_npm_lock and published_library:
        notes.append("package.json looks like a published library (named, not private, with an "
                     "entry point) and ships no lockfile. That is expected for a package consumed "
                     "as a dependency, so MCP-27 was not reported.")

    # ---- MCP-26: typosquat candidates among config-launched packages
    for p in cfg_pkgs:
        base = p["name"].split("/")[-1]
        if len(base) < 6:
            continue
        for pop in POPULAR:
            pb = pop.split("/")[-1]
            if len(pb) < 6 or base == pb:
                continue
            if lev(base.lower(), pb.lower()) == 1:
                emit(rule_id=["MCP-26"], verdict="adjudicate", confidence_hint="POSSIBLE",
                     file=p["file"], line=p["line"], evidence=p["evidence"],
                     why="A configured server package name is one edit away from a widely-used package, the shape of a typosquat.",
                     fix={"summary": "Verify the package name and publisher, then pin the verified name and version.",
                          "kind": "config"},
                     scoring={"exposure": 1, "impact": 4, "blast_radius": 4,
                              "rationale": "E=1 installation time; I=4 arbitrary code at install; B=4 the host."},
                     detector="dependency_check/typosquat",
                     false_positive_check="Edit-distance matching is noisy and legitimate forks look identical to squats. Held at POSSIBLE deliberately.",
                     references=["MCP-38 Sec.4/MCP-26"], cvss=None, near_match=pop)
                break

    findings = [{k: v for k, v in f.items() if v is not None} for f in findings]

    payload = {
        "candidates": findings,
        "notes": notes,
        "resolved_count": len(resolved),
        "declared_count": len(declared),
        "config_launched_packages": cfg_pkgs,
        "advisory_table_version": "2026-08 pinned local table; no network lookup performed",
        "errors": [],
    }

    if args.osv_out:
        queries = [{"package": {"name": n, "ecosystem": "npm"}, "version": i["version"]}
                   for n, i in sorted(resolved.items())]
        with open(args.osv_out, "w", encoding="utf-8") as fh:
            json.dump({"queries": queries}, fh, indent=2)
        payload["osv_query_file"] = args.osv_out
        payload["notes"].append(
            "OSV batch query written to %s. This script performs no network access; "
            "run `curl -d @%s https://api.osv.dev/v1/querybatch` separately for advisories "
            "beyond the pinned table." % (args.osv_out, args.osv_out))

    body = json.dumps(payload, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(body)
        print("dependency findings written: %s (%d candidates, %d config-launched packages)"
              % (args.out, len(findings), len(cfg_pkgs)))
    else:
        print(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
