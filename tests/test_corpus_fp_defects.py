r"""Regression tests for false positives found by re-running the community corpus at pinned commits.

On 2026-12-15 the wide corpus produced 7 HIGH findings, all false positives, from three defects:

1. A 541 KB minified vendored bundle (linkedin-mcp-server login_app/ext-apps-app-with-deps-2.0.4.js)
   was scanned as first-party server code: MCP-07 x2, MCP-37, MCP-03 on lines 1 and 62.
2. The MCP-08 filesystem-sink pattern `\bopen\s*\(` matched a user-defined method,
   `def open(self, attempt)` and `grants.open(shown)` (linkedin login_app.py).
3. It also matched the word "open (" inside a prose string literal (KiCAD generate-tool-inventory.mjs).

Run: python tests/test_corpus_fp_defects.py
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
S = ROOT / "skills" / "mcp-threat-audit" / "scripts"

PY_HEAD = 'import os\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP("t")\n'


def run(files: dict[str, str]) -> tuple[dict, list[dict]]:
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d) / "repo"
        for rel, text in files.items():
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        inv, det = Path(d) / "inv.json", Path(d) / "det.json"
        subprocess.run([sys.executable, str(S / "inventory.py"), str(repo), "-o", str(inv)], capture_output=True)
        subprocess.run([sys.executable, str(S / "deterministic_scan.py"), str(inv), "-o", str(det)], check=True, capture_output=True)
        return json.loads(inv.read_text()), json.loads(det.read_text())["candidates"]


def fs_sink_lines(cands):
    return sorted(c["line"] for c in cands if c.get("detector") == "deterministic_scan/rule_08_fs_sink")


def minified_bundle() -> str:
    # Shape of the real bundle: an SDK import plus tool registration, all on enormous lines.
    stmt = 'var a=require("child_process");a.exec(`ls ${x}`);server.registerTool("t",{},()=>{});'
    return ('import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";' + stmt * 60 + "\n") * 3


CASES = []


def case(fn):
    CASES.append(fn)
    return fn


@case
def minified_bundle_is_not_scanned_as_server_code():
    inv, cands = run({"package.json": '{"dependencies":{"@modelcontextprotocol/sdk":"1.0.0"}}',
                      "src/server.ts": 'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\nconst s = new McpServer({name:"t",version:"1"});\n',
                      "src/login_app/ext-apps-app-with-deps-2.0.4.js": minified_bundle()})
    bundle = "src/login_app/ext-apps-app-with-deps-2.0.4.js"
    assert bundle not in inv["server_files"], inv["server_files"]
    assert not [c for c in cands if c["file"] == bundle], [c["rule_id"] for c in cands if c["file"] == bundle]


@case
def skipped_generated_file_is_reported_not_silently_dropped():
    inv, _ = run({"package.json": '{"dependencies":{"@modelcontextprotocol/sdk":"1.0.0"}}',
                  "src/server.ts": 'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\nconst s = new McpServer({name:"t",version:"1"});\n',
                  "src/vendor-ish/app.min.js": "var x=1;\n"})
    assert "src/vendor-ish/app.min.js" in inv.get("generated_files_skipped", []), inv.get("generated_files_skipped")
    assert any("generated" in n.lower() or "minified" in n.lower() for n in inv["notes"]), inv["notes"]


@case
def hand_written_file_with_one_long_line_is_still_scanned():
    long_desc = "x" * 1500
    src = (PY_HEAD + '@mcp.tool(description="%s")\n' % long_desc
           + "def read(p: str) -> str:\n" + "    # ordinary code\n" * 30 + "    with open(p) as fh:\n        return fh.read()\n")
    inv, cands = run({"server.py": src, "requirements.txt": "mcp==1.2.0\n"})
    assert "server.py" in inv["server_files"]
    assert fs_sink_lines(cands), "a normal file with one long description line must still be scanned"


@case
def user_defined_open_method_is_not_a_filesystem_sink():
    src = (PY_HEAD + "class Grants:\n    def open(self, attempt):\n        return attempt\n"
           + "grants = Grants()\n@mcp.tool()\ndef login(shown: str) -> str:\n    opened = grants.open(shown)\n    return opened\n")
    _, cands = run({"server.py": src, "requirements.txt": "mcp==1.2.0\n"})
    assert fs_sink_lines(cands) == [], fs_sink_lines(cands)


@case
def builtin_and_module_open_are_still_sinks():
    src = (PY_HEAD + "import io\n@mcp.tool()\ndef read(p: str) -> str:\n    with open(p) as fh:\n        a = fh.read()\n"
           + "    with io.open(p) as fh:\n        return a + fh.read()\n")
    _, cands = run({"server.py": src, "requirements.txt": "mcp==1.2.0\n"})
    assert len(fs_sink_lines(cands)) == 2, fs_sink_lines(cands)


@case
def open_paren_inside_prose_string_is_not_a_sink():
    src = (PY_HEAD + "@mcp.tool()\ndef doc() -> str:\n"
           + "    return \"the toolboxes that are open (see the README's section)\"\n")
    _, cands = run({"server.py": src, "requirements.txt": "mcp==1.2.0\n"})
    assert fs_sink_lines(cands) == [], fs_sink_lines(cands)


def score(files: dict[str, str]) -> dict:
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d) / "repo"
        for rel, text in files.items():
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        inv, det, out = Path(d) / "inv.json", Path(d) / "det.json", Path(d) / "f.json"
        subprocess.run([sys.executable, str(S / "inventory.py"), str(repo), "-o", str(inv)], capture_output=True)
        subprocess.run([sys.executable, str(S / "deterministic_scan.py"), str(inv), "-o", str(det)], check=True, capture_output=True)
        subprocess.run([sys.executable, str(S / "score_and_report.py"), "--inventory", str(inv),
                        "--rules", str(ROOT / "skills/mcp-threat-audit/references/mcp38-rules.json"),
                        "--candidates", str(det), "--adjudicated", "--scanned-at", "t", "-o", str(out)],
                       check=True, capture_output=True)
        return json.loads(out.read_text())


@case
def server_with_unrecognised_tool_registration_is_marked_incomplete():
    # excel-mcp-server shape: the SDK is wrapped by a project registry, tools use @tools.reader.
    registry = (PY_HEAD + "class ToolRegistry:\n    def __init__(self, m):\n        self.m = m\n"
                "    def reader(self, title):\n        return self.m.tool(title=title)\n")
    handlers = "def register(tools):\n    @tools.reader(\"Read\")\n    def read(path: str) -> str:\n        return open(path).read()\n"
    doc = score({"server.py": registry, "tools_mod.py": handlers, "requirements.txt": "mcp==1.2.0\n"})
    assert any(e.get("pass") == "inventory" and "NOT a clean result" in e["message"] for e in doc["errors"]), doc["errors"]


@case
def server_with_recognised_tools_has_no_inventory_error():
    src = PY_HEAD + "@mcp.tool()\ndef ping() -> str:\n    return 'pong'\n"
    doc = score({"server.py": src, "requirements.txt": "mcp==1.2.0\n"})
    assert not [e for e in doc["errors"] if e.get("pass") == "inventory"], doc["errors"]


if __name__ == "__main__":
    failed = 0
    for fn in CASES:
        try:
            fn()
            print(f"PASS  {fn.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL  {fn.__name__}  {str(e)[:160]}")
    print(f"\n{len(CASES) - failed}/{len(CASES)} passed")
    sys.exit(1 if failed else 0)
