"""Regression tests for MCP-33's unbounded-SQL check.

Defect (found by dispatching the analysts against comment-stripped fixtures):
the LIMIT lookahead ran under re.S with `.*`, so it scanned to the END OF THE FILE.
Any later occurrence of the word LIMIT - a comment, another bounded query, a
rate-limiter - silenced every unbounded query above it. Once that was unmasked, a
schema `default:` string was flagged as a query a handler executes.

Run: python tests/test_rule_33_sql_limit.py
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
S = ROOT / "skills" / "mcp-threat-audit" / "scripts"

HEADER = 'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\nconst server = new McpServer({ name: "t", version: "1" });\n'


def tool(name, body, schema_default=None):
    props = '{ q: { type: "string" } }'
    if schema_default:
        props = '{ sql: { type: "string", default: "%s" } }' % schema_default
    return (
        f'server.registerTool("{name}", {{ description: "d", inputSchema: {{ type: "object", properties: {props} }} }},\n'
        f"  async () => {{\n{body}\n    return {{ content: [] }};\n  }}\n);\n"
    )


def sql_lines(src: str) -> list[int]:
    """Return the lines MCP-33's no-LIMIT detector fires on for a one-file server."""
    with tempfile.TemporaryDirectory() as d:
        repo = Path(d) / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "package.json").write_text('{"dependencies":{"@modelcontextprotocol/sdk":"1.0.0"}}')
        (repo / "src" / "server.ts").write_text(HEADER + src)
        inv, det = Path(d) / "inv.json", Path(d) / "det.json"
        subprocess.run([sys.executable, str(S / "inventory.py"), str(repo), "-o", str(inv)], check=True, capture_output=True)
        subprocess.run([sys.executable, str(S / "deterministic_scan.py"), str(inv), "-o", str(det)], check=True, capture_output=True)
        out = json.loads(det.read_text())
        return sorted(c["line"] for c in out["candidates"]
                      if c.get("detector") == "deterministic_scan/rule_33_no_limit")


def line_of(src: str, needle: str) -> int:
    return (HEADER + src).split("\n").index(next(l for l in (HEADER + src).split("\n") if needle in l)) + 1


CASES = []


def case(fn):
    CASES.append(fn)
    return fn


@case
def unbounded_query_is_flagged():
    src = tool("a", '    const r = await db.query("SELECT * FROM users");')
    assert sql_lines(src) == [line_of(src, "SELECT * FROM users")]


@case
def bounded_query_is_not_flagged():
    src = tool("a", '    const r = await db.query("SELECT * FROM users LIMIT 50");')
    assert sql_lines(src) == []


@case
def later_comment_mentioning_limit_does_not_hide_query():
    # The original defect: the word LIMIT anywhere below suppressed this.
    src = tool("a", '    const r = await db.query("SELECT * FROM users");') + "// TODO: add a LIMIT here\n"
    assert sql_lines(src) == [line_of(src, "SELECT * FROM users")]


@case
def later_bounded_query_does_not_hide_earlier_unbounded_one():
    src = (tool("a", '    const r = await db.query("SELECT * FROM users");')
           + tool("b", '    const r = await db.query("SELECT id FROM orders LIMIT 10");'))
    assert sql_lines(src) == [line_of(src, "SELECT * FROM users")]


@case
def rate_limiter_does_not_hide_query():
    src = tool("a", '    const r = await db.query("SELECT * FROM users");') + "const limiter = rateLimit({ LIMIT: 5 });\n"
    assert sql_lines(src) == [line_of(src, "SELECT * FROM users")]


@case
def schema_default_string_is_not_a_query():
    src = tool("a", "    return null;", schema_default="SELECT * FROM customers")
    assert sql_lines(src) == []


@case
def multiline_template_literal_limit_is_respected():
    src = tool("a", "    const r = await db.query(`\n      SELECT *\n      FROM users\n      LIMIT 20`);")
    assert sql_lines(src) == []


@case
def sql_server_top_and_fetch_first_count_as_bounds():
    src = (tool("a", '    await db.query("SELECT TOP 10 * FROM users");')
           + tool("b", '    await db.query("SELECT * FROM users FETCH FIRST 10 ROWS ONLY");'))
    assert sql_lines(src) == []


# --- Patterns found on the community corpus after the first fix (KiCAD-MCP-Server,
# --- linkedin-mcp-server). A literal-only check was right in principle but too narrow.

@case
def adjacent_literal_concatenation_is_one_statement():
    # linkedin-mcp-server browser_import/extract.py: SELECT and FROM in separate literals.
    src = tool("a", '    const r = await db.query("SELECT host_key, name, value "\n      + "FROM cookies WHERE host_key = ?");')
    assert sql_lines(src) == [line_of(src, "SELECT host_key")]


@case
def adjacent_literal_concatenation_with_limit_is_bounded():
    src = tool("a", '    const r = await db.query("SELECT id, name "\n      + "FROM users "\n      + "LIMIT 10");')
    assert sql_lines(src) == []


@case
def query_builder_appending_limit_nearby_is_bounded():
    # KiCAD-MCP-Server jlcpcb_parts.py: parts list, LIMIT appended a few dozen lines later.
    body = ('    const parts = ["SELECT * FROM components WHERE 1=1"];\n'
            + "".join(f'    if (f{i}) parts.push("AND c{i} = ?");\n' for i in range(12))
            + '    parts.push("LIMIT ?");\n    const r = await db.query(parts.join(" "));')
    src = tool("a", body)
    assert sql_lines(src) == []


@case
def aggregate_without_group_by_returns_one_row():
    src = tool("a", '    const r = await db.query("SELECT COUNT(*) as total FROM components");')
    assert sql_lines(src) == []


@case
def aggregate_with_group_by_is_still_unbounded():
    src = tool("a", '    const r = await db.query("SELECT kind, COUNT(*) FROM components GROUP BY kind");')
    assert sql_lines(src) == [line_of(src, "GROUP BY kind")]


@case
def single_row_fetch_is_bounded():
    src = tool("a", '    cursor.execute("SELECT * FROM components WHERE lcsc = ?", [n]);\n    const row = cursor.fetchone();')
    assert sql_lines(src) == []


@case
def prose_starting_with_select_is_not_sql():
    # KiCAD ipc_backend.py: an error message, with a FROM hundreds of lines later.
    src = tool("a", '    return { message: "Select distinct copper layers" };') + "// ...\n" * 50 + 'const q = "x"; // data from upstream\n'
    assert sql_lines(src) == []


@case
def apostrophe_in_comment_does_not_desync_string_parsing():
    # Found on the vulnerable fixture: "// CyberArk's demonstrated ..." opened a fake
    # 1,611-char literal, inverting quote parity for the rest of the file.
    src = ("// CyberArk's demonstrated vector (one apostrophe: odd parity is the trigger).\n"
           + tool("a", '    const r = await db.query("SELECT * FROM customers WHERE tenant = \'acme\'");'))
    assert sql_lines(src) == [line_of(src, "SELECT * FROM customers")]


@case
def apostrophe_in_prose_string_does_not_desync():
    src = (tool("a", '    return { text: "it\'s fine", q: "SELECT x FROM y LIMIT 1" };')
           + tool("b", '    const r = await db.query("SELECT * FROM orders");'))
    assert sql_lines(src) == [line_of(src, "SELECT * FROM orders")]


@case
def url_in_string_is_not_a_comment():
    src = tool("a", '    const u = "https://example.com/x"; const r = await db.query("SELECT * FROM users");')
    assert sql_lines(src) == [line_of(src, "SELECT * FROM users")]


if __name__ == "__main__":
    failed = 0
    for fn in CASES:
        try:
            fn()
            print(f"PASS  {fn.__name__}")
        except AssertionError:
            failed += 1
            print(f"FAIL  {fn.__name__}")
    print(f"\n{len(CASES) - failed}/{len(CASES)} passed")
    sys.exit(1 if failed else 0)
