"""Regression tests for deterministic-layer defects reported by the LIVE-dispatched analysts.

These were found on 2026-12-15 when the three analyst subagents were dispatched for real
(fresh context, comment-stripped fixtures) instead of replayed from recordings. Both are
defects in deterministic_scan.py, not in the agents:

1. MCP-08 rule_08_join_absolute asserted CONFIRMED with a false mechanism for Node:
   "path.join ... is overridden entirely when that argument is absolute". Node's path.join
   does not do that (path.join('/srv/data', '/etc/passwd') === '/srv/data/etc/passwd');
   the real bypass is '../'. Worse, the check was SUPPRESSED by an isAbsolute guard
   anywhere in the file - which mitigates neither language, since '../' escapes both.

2. MCP-02 rule_02_config_secret missed a literal token in an HTTP header,
   "Authorization": "Bearer ghp_...", because the auth scheme prefix defeated the
   anchored secret-shape match.

Run: python tests/test_live_analyst_defects.py
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
S = ROOT / "skills" / "mcp-threat-audit" / "scripts"

TS_HEADER = 'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\nimport path from "path";\nimport fs from "fs";\nconst server = new McpServer({ name: "t", version: "1" });\nconst ALLOWED_ROOT = "/srv/data";\n'
PY_HEADER = 'import os\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP("t")\nBASE_DIR = "/srv/data"\n'


def scan(files: dict[str, str], deps: str = '{"dependencies":{"@modelcontextprotocol/sdk":"1.0.0"}}') -> list[dict]:
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d) / "repo"
        for rel, text in files.items():
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        if not (repo / "package.json").exists() and not any(r.endswith(".py") for r in files):
            (repo / "package.json").write_text(deps)
        inv, det = Path(d) / "inv.json", Path(d) / "det.json"
        subprocess.run([sys.executable, str(S / "inventory.py"), str(repo), "-o", str(inv)], check=True, capture_output=True)
        subprocess.run([sys.executable, str(S / "deterministic_scan.py"), str(inv), "-o", str(det)], check=True, capture_output=True)
        return json.loads(det.read_text())["candidates"]


def by(cands, detector):
    return [c for c in cands if c.get("detector") == detector]


TS_TOOL = ('server.registerTool("read_doc", { description: "d", inputSchema: { type: "object", properties: { file: { type: "string" } } } },\n'
           "  async ({ file }) => {\n{guard}    const target = path.join(ALLOWED_ROOT, file);\n"
           '    return { content: [{ type: "text", text: fs.readFileSync(target, "utf8") }] };\n  }\n);\n')
PY_TOOL = ('@mcp.tool()\ndef read_doc(file: str) -> str:\n{guard}    target = os.path.join(BASE_DIR, file)\n'
           '    with open(target) as fh:\n        return fh.read()\n')

CASES = []


def case(fn):
    CASES.append(fn)
    return fn


@case
def node_join_why_names_dotdot_not_absolute_override():
    hits = by(scan({"src/server.ts": TS_HEADER + TS_TOOL.replace("{guard}", "")}), "deterministic_scan/rule_08_join_absolute")
    assert len(hits) == 1, hits
    why = hits[0]["why"]
    assert "'../'" in why or "'..'" in why, why
    assert "overridden entirely when that argument is absolute" not in why, why


@case
def node_join_isabsolute_guard_alone_does_not_suppress():
    guard = '    if (path.isAbsolute(file)) throw new Error("absolute");\n'
    hits = by(scan({"src/server.ts": TS_HEADER + TS_TOOL.replace("{guard}", guard)}), "deterministic_scan/rule_08_join_absolute")
    assert len(hits) == 1, "isAbsolute does not stop '../' - must still assert"


@case
def node_join_with_real_containment_check_is_suppressed():
    guard = ('    const full = path.resolve(ALLOWED_ROOT, file);\n'
             '    const rel = path.relative(ALLOWED_ROOT, full);\n'
             '    if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error("outside");\n')
    hits = by(scan({"src/server.ts": TS_HEADER + TS_TOOL.replace("{guard}", guard)}), "deterministic_scan/rule_08_join_absolute")
    assert hits == [], hits


@case
def python_join_why_names_both_mechanisms():
    hits = by(scan({"server.py": PY_HEADER + PY_TOOL.replace("{guard}", ""), "requirements.txt": "mcp==1.2.0\n"}),
              "deterministic_scan/rule_08_join_absolute")
    assert len(hits) == 1, hits
    why = hits[0]["why"]
    assert "absolute" in why and ("'..'" in why or "'../'" in why), why


@case
def python_join_isabs_guard_alone_does_not_suppress():
    guard = '    if os.path.isabs(file):\n        raise ValueError("absolute")\n'
    hits = by(scan({"server.py": PY_HEADER + PY_TOOL.replace("{guard}", guard), "requirements.txt": "mcp==1.2.0\n"}),
              "deterministic_scan/rule_08_join_absolute")
    assert len(hits) == 1, "isabs does not stop '../' - must still assert"


@case
def python_join_with_realpath_and_commonpath_is_suppressed():
    # The excel-mcp-server shape that once fired CONFIRMED on a correct mitigation.
    guard = ('    if os.path.isabs(file):\n        raise ValueError("absolute")\n'
             '    full = os.path.realpath(os.path.join(BASE_DIR, file))\n'
             '    if os.path.commonpath([full, os.path.realpath(BASE_DIR)]) != os.path.realpath(BASE_DIR):\n'
             '        raise ValueError("outside")\n')
    hits = by(scan({"server.py": PY_HEADER + PY_TOOL.replace("{guard}", guard), "requirements.txt": "mcp==1.2.0\n"}),
              "deterministic_scan/rule_08_join_absolute")
    assert hits == [], hits


MCP_JSON = '''{
  "mcpServers": {
    "internal-api": {
      "url": "http://api.internal.acme.corp:8080/mcp",
      "headers": {
        "Authorization": "%s"
      }
    }
  }
}
'''


def config_secret_lines(value):
    cands = scan({".mcp.json": MCP_JSON % value, "src/server.ts": TS_HEADER})
    return [c["line"] for c in by(cands, "deterministic_scan/rule_02_config_secret")]


@case
def bearer_token_in_header_is_flagged():
    assert config_secret_lines("Bearer ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8") == [6]


@case
def bearer_env_reference_is_not_flagged():
    assert config_secret_lines("Bearer ${GITHUB_TOKEN}") == []


@case
def bearer_placeholder_is_not_flagged():
    assert config_secret_lines("Bearer <your-token>") == []


@case
def basic_auth_credential_is_flagged():
    assert config_secret_lines("Basic dXNlcm5hbWU6cGFzc3dvcmRwYXNzd29yZHBhc3N3b3JkMTIzNDU2") == [6]


if __name__ == "__main__":
    failed = 0
    for fn in CASES:
        try:
            fn()
            print(f"PASS  {fn.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL  {fn.__name__}  {str(e)[:150]}")
    print(f"\n{len(CASES) - failed}/{len(CASES)} passed")
    sys.exit(1 if failed else 0)
