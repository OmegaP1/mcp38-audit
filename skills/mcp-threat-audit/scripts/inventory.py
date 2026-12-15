#!/usr/bin/env python3
"""
Pass 1 of the MCP-38 audit: the single inventory walk.

Walks the tree exactly once and emits a shared artifact index that every later pass
(deterministic scanners and analyst subagents) consumes. Nothing downstream re-walks
the tree; that is the whole point of this file.

Exits fast and cleanly when the repository has no MCP surface at all.

    python inventory.py <root> [-o inventory.json]

Exit codes:  0 = MCP surface found
             3 = no MCP surface (not an error; callers should stop here)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

if sys.version_info < (3, 10):
    sys.exit("mcp-threat-audit needs Python 3.10 or newer (found %d.%d)." % sys.version_info[:2])

# ---------------------------------------------------------------- config

# A directory containing this marker is skipped entirely. Shipped in this skill's own
# scripts/ and references/ directories, because a security scanner's pattern definitions
# look exactly like the vulnerabilities they hunt: `redirect_uri` inside a regex made
# inventory.py itself register as an OAuth proxy and produced a CRITICAL MCP-04 false
# positive when the skill scanned the repository it lives in.
IGNORE_MARKER = ".mcp-audit-ignore"

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "env", ".tox", "dist", "build", ".next", ".nuxt", "target", "vendor",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "coverage", ".idea",
    ".gradle", "Pods", ".terraform", "site-packages", ".cache",
}

CODE_EXT = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rs", ".java", ".rb"}
MAX_FILE_BYTES = 2_000_000

# Files whose *name* alone marks a client-config surface.
CLIENT_CONFIG_NAMES = {
    ".mcp.json", "mcp.json", "claude_desktop_config.json",
    "cline_mcp_settings.json", "windsurf_mcp_config.json",
}
CLIENT_CONFIG_SUFFIXES = (
    os.path.join(".cursor", "mcp.json"),
    os.path.join(".vscode", "mcp.json"),
    os.path.join(".claude", "mcp.json"),
    os.path.join(".continue", "mcp.json"),
)

DEP_MANIFESTS = {
    "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
    "pyproject.toml", "requirements.txt", "uv.lock", "poetry.lock", "Pipfile.lock",
    "go.mod", "go.sum", "Cargo.toml", "Cargo.lock",
}

DEPLOY_NAMES = {"Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
DEPLOY_RE = re.compile(r"(^|/)(Dockerfile[.\w-]*|.*\.ya?ml)$", re.I)
K8S_HINT = re.compile(r"^\s*(apiVersion|kind)\s*:", re.M)

# ---------------------------------------------------------------- MCP markers

SDK_IMPORT = re.compile(
    r"""(?x)
    (?: from | require\s*\( | import ) \s* ['"]@modelcontextprotocol/sdk
  | ^\s*(?:from|import)\s+mcp(?:\.\w+)*\s
  | \bfrom\s+mcp\.server(?:\.\w+)*\s+import\b
  | \bmodelcontextprotocol/(?:go|rust)-sdk\b
    """,
    re.M,
)

SERVER_CTOR = re.compile(
    r"\b(?:new\s+McpServer|new\s+Server\s*\(\s*\{|FastMCP\s*\(|mcp\.server\.Server\s*\(|"
    r"McpServer\s*\(|server\.Server\s*\(|"
    # The Python low-level SDK is instantiated as a bare `Server("name")`. Without this the
    # official fetch/git/time servers were not recognised as MCP servers AT ALL, so every
    # code rule silently skipped them. Found by scanning the reference servers.
    r"=\s*Server\s*\(\s*['\"])",
)

TOOL_REG = re.compile(
    r"""(?x)
    \.\s*registerTool\s*\(
  | \.\s*tool\s*\(
  | \.\s*setRequestHandler\s*\(\s*(?:ListTools|CallTool)
  | @\s*mcp\.tool\s*\(
  | @\s*\w+\.tool\s*\(
  | \.\s*add_tool\s*\(
  | \.\s*addTool\s*\(
  | @\s*\w+\.(?:list_tools|call_tool)\s*\(        # Python low-level SDK decorators
  | ListToolsRequestSchema
    """,
)

RESOURCE_REG = re.compile(r"\.\s*registerResource\s*\(|@\s*mcp\.resource\s*\(|\.\s*add_resource\s*\(")
PROMPT_REG = re.compile(r"\.\s*registerPrompt\s*\(|@\s*mcp\.prompt\s*\(")

TRANSPORTS = [
    ("stdio", re.compile(r"\bStdioServerTransport\b|\bstdio_server\b|\bStdioTransport\b")),
    ("http_streamable", re.compile(r"\bStreamableHTTPServerTransport\b|\bstreamable_http\b|\bcreateMcpExpressApp\b")),
    ("http_sse", re.compile(r"\bSSEServerTransport\b|\bsse_server\b|\bSseTransport\b")),
]

OAUTH_MARKER = re.compile(
    r"authorization_endpoint|/authorize\b|client_credentials|redirect_uri|"
    r"authorization_code|dynamic_client_registration|/register\b",
)

# Tool-name extraction. Deliberately conservative: a name we cannot read confidently
# is better omitted than guessed, because the manifest analyst will read the file anyway.
TOOL_NAME_PATTERNS = [
    re.compile(r"""\.\s*registerTool\s*\(\s*['"]([^'"]{1,120})['"]"""),
    re.compile(r"""\.\s*tool\s*\(\s*['"]([^'"]{1,120})['"]"""),
    re.compile(r"""\.\s*add_tool\s*\(\s*['"]([^'"]{1,120})['"]"""),
    re.compile(r"""@\s*mcp\.tool\s*\(\s*(?:name\s*=\s*)?['"]([^'"]{1,120})['"]"""),
    re.compile(r"""name\s*=\s*['"]([^'"]{1,120})['"]\s*,\s*description\s*="""),
    # fastmcp (npm): server.addTool({ name: 'x', description: ... })
    re.compile(r"""\.\s*addTool\s*\(\s*\{\s*name\s*:\s*['"`]([^'"`]{1,120})['"`]"""),
]
# `@mcp.tool()` with no name argument: the decorated function's name is the tool name.
# `@mcp.tool()` with no name argument: the decorated function's name is the tool name.
# Also matches `@mcp.tool(` opening a MULTI-LINE argument list, which is how the popular
# excel-mcp-server declares annotations - the single-line-only form missed every tool it has.
BARE_DECORATOR = re.compile(r"^\s*@\s*(?:mcp|app|server|tool_router)\.tool\s*\((?:\s*\)\s*)?$")
DECORATOR_OPEN = re.compile(r"^\s*@\s*(?:mcp|app|server|tool_router)\.tool\s*\(")
DEF_NAME = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)\s*\(")

# Two registration styles that the literal-only patterns above miss entirely. Both were
# found by scanning the official reference servers, where they cost ~40 tools in the
# `everything` server and every tool in the Python low-level servers.
#
# 1. registerTool(name, config, handler) where `name` is a module const, not a literal.
REG_BY_IDENT = re.compile(
    r"""\.\s*(?:registerTool|tool|add_tool)\s*\(\s*(?P<ident>[A-Za-z_$][\w$]*)\s*,""")
CONST_STR = re.compile(
    r"""(?m)^\s*(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*(?::[^=]{0,60})?=\s*"""
    r"""(?P<q>["'`])(?P<val>[^"'`]{1,120})(?P=q)""")

# 2. The low-level SDK: a list_tools handler returning Tool(name="x", ...) objects, in
#    Python, or { name: "x", description: ... } literals in a tools array, in TypeScript.
PY_TOOL_OBJ = re.compile(r"""\bTool\s*\(\s*(?:\s*#[^\n]*\n\s*)?name\s*=\s*(?P<q>["'])(?P<val>[^"']{1,120})(?P=q)""")
LOWLEVEL_MARKER = re.compile(r"list_tools|ListToolsRequestSchema|setRequestHandler")


def read_text(path: str) -> str | None:
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except (OSError, ValueError):
        return None


def rel(root: str, path: str) -> str:
    return os.path.relpath(path, root).replace(os.sep, "/")


def extract_tool_names(text: str) -> list[dict]:
    """Return [{name, line}] for tools this file registers."""
    out: list[dict] = []
    lines = text.splitlines()
    for pat in TOOL_NAME_PATTERNS:
        for m in pat.finditer(text):
            # anchor on the name literal, not on the registerTool( call: multi-line
            # registrations put the name on a later line and the evidence must point at it
            out.append({"name": m.group(1), "line": text[: m.start(1)].count("\n") + 1})
    # Python decorators: `@mcp.tool()`, and `@mcp.tool(` with a multi-line argument list.
    # Scan forward to the decorated def rather than assuming it is the next line.
    for i, line in enumerate(lines):
        if not DECORATOR_OPEN.match(line):
            continue
        for j in range(i + 1, min(i + 25, len(lines))):
            nxt = lines[j]
            if DECORATOR_OPEN.match(nxt):
                break  # a second tool decorator: this one had no def
            dm = DEF_NAME.match(nxt)
            if dm:
                out.append({"name": dm.group(1), "line": j + 1})
                break

    # registerTool(<const>, ...) - resolve the identifier against module-level constants
    consts = {m.group("name"): (m.group("val"), text[: m.start("val")].count("\n") + 1)
              for m in CONST_STR.finditer(text)}
    for m in REG_BY_IDENT.finditer(text):
        ident = m.group("ident")
        if ident in consts:
            val, cline = consts[ident]
            out.append({"name": val, "line": cline})
        else:
            # Registered under a name this pass cannot resolve. Recorded so the tool count
            # is not silently short, with the call site as the anchor.
            out.append({"name": "<unresolved:%s>" % ident,
                        "line": text[: m.start("ident")].count("\n") + 1})

    # low-level SDK: Tool(name="x") objects inside a list_tools handler
    if LOWLEVEL_MARKER.search(text):
        for m in PY_TOOL_OBJ.finditer(text):
            out.append({"name": m.group("val"), "line": text[: m.start("val")].count("\n") + 1})
    # dedupe on (name, line)
    seen, uniq = set(), []
    for t in out:
        key = (t["name"], t["line"])
        if key not in seen:
            seen.add(key)
            uniq.append(t)
    return uniq


def parse_client_config(text: str, path_rel: str) -> dict | None:
    """Parse an mcpServers-shaped config. Returns None if it is not one."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    servers = data.get("mcpServers") or data.get("servers")
    if not isinstance(servers, dict):
        return None

    parsed = []
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        parsed.append({
            "name": name,
            "command": spec.get("command"),
            "args": spec.get("args") if isinstance(spec.get("args"), list) else [],
            "url": spec.get("url"),
            "env_keys": sorted(spec.get("env").keys()) if isinstance(spec.get("env"), dict) else [],
            "header_keys": sorted(spec.get("headers").keys()) if isinstance(spec.get("headers"), dict) else [],
            "transport": ("http_streamable" if spec.get("url") else "stdio"),
        })
    return {"file": path_rel, "servers": parsed}


# Generated and minified code is not the repository's own surface. linkedin-mcp-server ships a
# 541 KB vendored bundle (ext-apps-app-with-deps-2.0.4.js) that bundles an MCP SDK, so it was
# classed as a server file and produced 4 HIGH false positives on its minified lines. Skipped
# files are listed in the inventory, never dropped silently.
GENERATED_NAME = re.compile(r"\.min\.(?:js|mjs|cjs)$|[.-]bundle\.(?:js|mjs|cjs)$|with-deps[^/]*\.(?:js|mjs|cjs)$", re.I)
GENERATED_HEADER = re.compile(r"@generated\b|^\W*Code generated .* DO NOT EDIT\.", re.M)  # case-sensitive conventions only


def looks_generated(fn: str, text: str) -> bool:
    if GENERATED_NAME.search(fn):
        return True
    head = "\n".join(text[:4096].split("\n")[:5])   # a header marker, not prose further down
    if GENERATED_HEADER.search(head):
        return True
    lines = text[:262144].split("\n")
    # Minified: a few enormous lines make up most of the file. One long description line
    # in hand-written code is not enough - the mean line length must be extreme too.
    long_lines = sum(1 for ln in lines if len(ln) > 1000)
    mean = sum(len(ln) for ln in lines) / max(len(lines), 1)
    return long_lines >= 1 and mean > 400


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("-o", "--out", default=None)
    ap.add_argument("--exclude", action="append", default=[],
                    help="path substring to exclude; repeatable")
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        print(json.dumps({"error": "not a directory: %s" % root}))
        return 2

    inv: dict = {
        "root": root,
        "files_scanned": 0,
        "loc_scanned": 0,
        "server_files": [],       # files that construct/register MCP server surface
        "sdk_files": [],          # files that merely import an MCP SDK
        "client_configs": [],     # parsed mcpServers configs
        "dep_manifests": [],
        "deploy_files": [],
        "oauth_files": [],
        "tools": [],              # {name, file, line}
        "transports": [],
        "resource_files": [],
        "prompt_files": [],
        "languages": [],
        "notes": [],
        "generated_files_skipped": [],
    }

    lang_ext = {}
    transports_found: set[str] = set()

    excluded_dirs: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".egg-info")]
        if IGNORE_MARKER in filenames:
            excluded_dirs.append(rel(root, dirpath))
            dirnames[:] = []
            continue
        if any(x and x in rel(root, dirpath) for x in args.exclude):
            excluded_dirs.append(rel(root, dirpath))
            dirnames[:] = []
            continue
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            r = rel(root, full)
            ext = os.path.splitext(fn)[1].lower()

            if fn in DEP_MANIFESTS:
                inv["dep_manifests"].append(r)

            if fn in DEPLOY_NAMES or fn.startswith("Dockerfile"):
                inv["deploy_files"].append(r)

            # client configs, by name or by path suffix
            is_cfg_name = fn in CLIENT_CONFIG_NAMES
            is_cfg_path = any(r.endswith(s.replace(os.sep, "/")) for s in CLIENT_CONFIG_SUFFIXES)
            if is_cfg_name or is_cfg_path or (ext == ".json" and fn.endswith("mcp.json")):
                text = read_text(full)
                if text:
                    inv["files_scanned"] += 1
                    inv["loc_scanned"] += text.count("\n") + 1
                    cfg = parse_client_config(text, r)
                    if cfg:
                        inv["client_configs"].append(cfg)
                        for s in cfg["servers"]:
                            transports_found.add(s["transport"])
                continue

            if ext not in CODE_EXT and ext not in {".yml", ".yaml"}:
                continue

            text = read_text(full)
            if text is None:
                continue
            if ext in CODE_EXT and looks_generated(fn, text):
                inv["generated_files_skipped"].append(r)
                continue
            inv["files_scanned"] += 1
            inv["loc_scanned"] += text.count("\n") + 1
            if ext in CODE_EXT:
                lang_ext[ext] = lang_ext.get(ext, 0) + 1

            # k8s-shaped yaml counts as deployment surface
            if ext in {".yml", ".yaml"}:
                if K8S_HINT.search(text) and r not in inv["deploy_files"]:
                    inv["deploy_files"].append(r)
                continue

            has_sdk = bool(SDK_IMPORT.search(text))
            has_ctor = bool(SERVER_CTOR.search(text))
            has_tool = bool(TOOL_REG.search(text))

            if has_sdk and r not in inv["sdk_files"]:
                inv["sdk_files"].append(r)

            if has_ctor or has_tool:
                inv["server_files"].append(r)
                for name, pat in TRANSPORTS:
                    if pat.search(text):
                        transports_found.add(name)
                for t in extract_tool_names(text):
                    inv["tools"].append({"name": t["name"], "file": r, "line": t["line"]})

            if RESOURCE_REG.search(text):
                inv["resource_files"].append(r)
            if PROMPT_REG.search(text):
                inv["prompt_files"].append(r)
            if OAUTH_MARKER.search(text) and (has_sdk or has_ctor or has_tool):
                inv["oauth_files"].append(r)

    # ---- derive roles
    roles = []
    if inv["server_files"]:
        roles.append("server")
    if inv["client_configs"]:
        roles.append("client_config")
    if inv["oauth_files"]:
        roles.append("proxy")

    # A server that uses an SDK but registers nothing is still a server surface.
    if not roles and inv["sdk_files"]:
        roles.append("server")
        inv["notes"].append(
            "MCP SDK imported but no tool registration or server constructor matched. "
            "Treated as a server surface with low confidence; the code analyst should confirm."
        )

    if not transports_found and "server" in roles:
        transports_found.add("unknown")

    ext_lang = {".ts": "typescript", ".tsx": "typescript", ".js": "javascript", ".jsx": "javascript",
                ".mjs": "javascript", ".cjs": "javascript", ".py": "python", ".go": "go",
                ".rs": "rust", ".java": "java", ".rb": "ruby"}
    langs = sorted({ext_lang[e] for e in lang_ext if e in ext_lang})

    unsupported = [l for l in langs if l in {"go", "rust", "java", "ruby"}]
    if unsupported and "server" in roles:
        inv["notes"].append(
            "Languages present that the deterministic scanners do not cover: %s. "
            "Bucket-A code rules (MCP-07/08/09/30/32/33/37/38) will under-report on those files. "
            "Stated as a coverage gap, not silently skipped." % ", ".join(unsupported)
        )

    if inv["generated_files_skipped"]:
        g = inv["generated_files_skipped"]
        inv["notes"].append(
            "%d generated or minified file%s not scanned as first-party code (vendored bundles, "
            "*.min.js, @generated headers): %s. Their contents were not audited."
            % (len(g), "" if len(g) == 1 else "s", ", ".join(sorted(g)[:6]) + (" ..." if len(g) > 6 else "")))
    if excluded_dirs:
        inv["notes"].append(
            "Skipped %d director%s carrying a %s marker or matching --exclude: %s. "
            "These are excluded from the audit and nothing is asserted about them."
            % (len(excluded_dirs), "y" if len(excluded_dirs) == 1 else "ies",
               IGNORE_MARKER, ", ".join(sorted(excluded_dirs)[:6])))
    inv["excluded_dirs"] = sorted(excluded_dirs)

    inv["roles"] = roles or ["none"]
    inv["languages"] = langs
    inv["transports"] = sorted(transports_found)
    inv["has_mcp_surface"] = bool(roles)
    inv["deployment_visible"] = bool(inv["deploy_files"])
    inv["tool_count"] = len(inv["tools"])
    inv["server_count"] = sum(len(c["servers"]) for c in inv["client_configs"])

    # Precondition gates, consumed by later passes so they can skip cleanly
    # rather than emitting absence-proofs.
    inv["preconditions"] = {
        "is_server": "server" in inv["roles"],
        "is_client_config": "client_config" in inv["roles"],
        "is_oauth_proxy": "proxy" in inv["roles"],
        "has_http_transport": any(t.startswith("http") for t in inv["transports"]),
        "has_stdio_transport": "stdio" in inv["transports"],
        "multi_server": inv["server_count"] > 1,
        "has_resources": bool(inv["resource_files"]),
        "deployment_visible": inv["deployment_visible"],
    }

    payload = json.dumps(inv, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload)
        print("inventory written: %s" % args.out)
        print("has_mcp_surface=%s roles=%s tools=%d files=%d"
              % (inv["has_mcp_surface"], ",".join(inv["roles"]), inv["tool_count"], inv["files_scanned"]))
    else:
        print(payload)

    return 0 if inv["has_mcp_surface"] else 3


if __name__ == "__main__":
    sys.exit(main())
