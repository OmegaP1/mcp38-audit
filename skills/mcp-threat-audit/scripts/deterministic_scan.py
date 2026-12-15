#!/usr/bin/env python3
"""
Pass 2: deterministic detectors. No LLM.

Reads the inventory produced by inventory.py and opens only the files it lists.
Emits candidate findings, each with file:line and a verbatim evidence snippet.

Two output classes:

  verdict = "assert"      the evidence IS the defect. Goes straight to the report
                          at CONFIRMED. No agent needs to look at it.
  verdict = "adjudicate"  a sink was found and the sanitiser question cannot be
                          decided by pattern matching. Handed to the code analyst,
                          which either confirms (LIKELY) or drops it.

A candidate that reaches the report without passing one of those two gates is a bug
in this file.

    python deterministic_scan.py <inventory.json> [-o candidates.json]
"""
from __future__ import annotations

import argparse
import json
import os
import bisect
import itertools
import re
import sys
import unicodedata

# ------------------------------------------------------------------ helpers

TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|fixtures?|examples?|samples?|e2e|mocks?|__mocks__)(/|$)"
    r"|\.(test|spec)\.[jt]sx?$|(^|/)conftest\.py$|(^|/)test_[^/]+\.py$|[^/]+_test\.(py|go)$",
    re.I,
)
EXAMPLE_FILE = re.compile(r"\.(example|sample|template|dist)$|\.example\.|\.sample\.", re.I)


def is_test_path(p: str) -> bool:
    return bool(TEST_PATH.search(p) or EXAMPLE_FILE.search(p))


class Ctx:
    def __init__(self, root: str, inv: dict):
        self.root = root
        self.inv = inv
        self.pre = inv.get("preconditions", {})
        self._cache: dict[str, list[str]] = {}
        self.findings: list[dict] = []
        self.skipped: list[str] = []
        self.errors: list[dict] = []

    def lines(self, relpath: str) -> list[str]:
        if relpath not in self._cache:
            full = os.path.join(self.root, relpath.replace("/", os.sep))
            try:
                with open(full, "r", encoding="utf-8", errors="replace") as fh:
                    self._cache[relpath] = fh.read().splitlines()
            except OSError as exc:
                self._cache[relpath] = []
                self.errors.append({"pass": "read:%s" % relpath, "message": str(exc)})
        return self._cache[relpath]

    def text(self, relpath: str) -> str:
        return "\n".join(self.lines(relpath))

    def emit(self, *, rules, verdict, file, line, evidence, why, fix, fix_kind,
             exposure, impact, blast, rationale, detector, fp_check,
             confidence=None, refs=None, extra=None):
        snippet = (evidence or "").strip()
        if not snippet:
            return  # no evidence, no finding
        f = {
            "rule_id": rules if isinstance(rules, list) else [rules],
            "verdict": verdict,
            "confidence_hint": confidence or ("CONFIRMED" if verdict == "assert" else "LIKELY"),
            "file": file,
            "line": line,
            "evidence": snippet[:400],
            "why": why,
            "fix": {"summary": fix, "kind": fix_kind},
            "scoring": {"exposure": exposure, "impact": impact, "blast_radius": blast,
                        "rationale": rationale},
            "detector": detector,
            "false_positive_check": fp_check,
            "references": refs or [],
        }
        if extra:
            f.update(extra)
        self.findings.append(f)

    def scan(self, relpath: str, pattern: re.Pattern, *, skip_tests=True):
        """Yield (lineno, line, match) for a line-wise regex over one file."""
        if skip_tests and is_test_path(relpath):
            return
        for i, line in enumerate(self.lines(relpath), 1):
            m = pattern.search(line)
            if m:
                yield i, line, m


# ------------------------------------------------------------------ provenance
# The single largest false-positive class found when scanning third-party MCP servers:
# a path or URL that comes from server CONFIGURATION is not the same as one that comes
# from a MODEL-SUPPLIED tool parameter. The official memory server reads
# process.env.MEMORY_FILE_PATH at startup and passes it into a class field; flagging that
# as path traversal is wrong, and it produced two HIGH findings on well-written code.
#
# These two functions bound the guess: collect the names a handler could plausibly have
# supplied, and the names that provably came from configuration. A sink whose root
# identifier is config-derived and is NOT a handler parameter is skipped.

HANDLER_PARAMS = re.compile(
    r"""(?x)
    async \s* (?:function\s*\w*\s*)? \(\s*\{(?P<destructured>[^}]{0,300})\}   # async ({ a, b })
  | async \s* \(\s*(?P<single>\w+)\s*\)\s*=>                                  # async (args) =>
  | ^\s*(?:async\s+)?def\s+\w+\s*\((?P<pyargs>[^)]{0,300})\)                  # def tool(a, b)
    """, re.M)

CONFIG_ASSIGN = re.compile(
    r"""(?x)
    (?:const|let|var)?\s*(?P<name>[A-Za-z_$][\w$]*)\s*[:=][^;
]{0,160}?
      (?: process\.env
        | os\.environ
        | os\.getenv
        | process\.argv
        | sys\.argv
        | import\.meta
        | argv
        | config
        | settings
        | getConfig
        | fileURLToPath
        | __dirname
        | __file__ )
    """)


def handler_param_names(blob: str) -> set:
    """Identifiers a tool handler could have received. Over-inclusive on purpose: a name we
    wrongly believe is a parameter costs a false positive, but a name we wrongly believe is
    config costs a missed vulnerability, and that is the worse error."""
    out = set()
    for m in HANDLER_PARAMS.finditer(blob):
        for group in ("destructured", "pyargs"):
            raw = m.group(group)
            if raw:
                for part in raw.split(","):
                    nm = part.split(":")[0].split("=")[0].strip().lstrip("*")
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", nm or "") and nm not in ("self", "cls"):
                        out.add(nm)
        if m.group("single"):
            out.add(m.group("single"))
    return out


def config_derived_names(blob: str) -> set:
    """Identifiers provably assigned from environment, argv, module path or a config object."""
    return {m.group("name") for m in CONFIG_ASSIGN.finditer(blob)
            if m.group("name") and m.group("name") not in ("if", "return", "const", "let", "var")}


ROOT_IDENT = re.compile(r"[A-Za-z_$][\w$.]*")


def sink_root_identifier(line: str, sink_pat: re.Pattern) -> str | None:
    """The first identifier passed to the sink call on this line."""
    m = sink_pat.search(line)
    if not m:
        return None
    tail = line[m.end() - 1:]
    am = re.search(r"\(\s*([A-Za-z_$][\w$.]*)", tail)
    return am.group(1) if am else None


def is_config_provenance(ident: str | None, cfg: set, params: set) -> bool:
    """True when the value provably came from configuration rather than a tool parameter."""
    if not ident:
        return False
    base = ident.split(".")[0]
    if base == "this":
        # A class field. Model-supplied values are not usually stashed on `this` before a
        # sink; server configuration routinely is (the memory server's pattern).
        return True
    if base in params:
        return False
    return base in cfg


VALIDATED_BY = re.compile(
    r"""(?x)
    (?P<name>[A-Za-z_$][\w$]*) \s* = \s*
      \w*(?:validate|sanitiz|sanitise|check|assert|ensure|normalize|normalise|safe)\w*\s*\(
    """, re.I)
URL_TYPED_PARAM = re.compile(r"^\s*\w+\s*:\s*URL\s*[,)]", re.M)


def validated_names(blob: str) -> set:
    """Identifiers assigned from the return of a validation-shaped function."""
    return {m.group("name") for m in VALIDATED_BY.finditer(blob)}


def PARAM_IN_URL_EXPR(line: str, params: set) -> bool:
    """True when a handler parameter appears in the expression passed to the sink."""
    if not params:
        return False
    idents = set(re.findall(r"[A-Za-z_$][\w$]*", line))
    return bool(idents & params)


# ------------------------------------------------------------------ MCP-02  credentials

SECRET_KEY_NAME = re.compile(
    r"(api[_-]?key|secret|token|password|passwd|credential|private[_-]?key|"
    r"access[_-]?key|client[_-]?secret|auth|bearer|dsn|connection[_-]?string)", re.I)
PLACEHOLDER = re.compile(
    r"^\s*$|^\$|\$\{|<[^>]+>|^(your|my|the)[-_ ]|xxx+|\.\.\.|placeholder|changeme|example|"
    r"^(fake|dummy|test|sample|redacted|todo)|EXAMPLE|^(true|false|null|\d+)$", re.I)
SECRET_SHAPE = re.compile(
    r"^(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{15,}|[A-Za-z0-9+/]{40,}={0,2})$")
AUTH_SCHEME = re.compile(r"^\s*(?:Bearer|Basic|Token|Bot|ApiKey)\s+", re.I)
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)

ENV_DUMP = re.compile(
    r"""(?x)
    (?:return|content|text|json|value)\b[^;\n]{0,60}\b(?:process\.env|os\.environ)\b\s*[,)}\]]
  | JSON\.stringify\s*\(\s*process\.env\s*\)
  | \bdict\s*\(\s*os\.environ\s*\)
  | \bjson\.dumps\s*\(\s*(?:dict\s*\(\s*)?os\.environ
  | \bObject\.entries\s*\(\s*process\.env\s*\)
  | \bObject\.keys\s*\(\s*process\.env\s*\)
  | \b(?:os\.environ|process\.env)\b\s*$
    """)
ENV_TOOL_NAME = re.compile(r"print_?env|dump_?env|get_?env(?:iron)?|list_?env|read_?secret|"
                           r"list_?credential|show_?config|env_?var", re.I)
# `.env` is anchored at a path boundary and must not follow an identifier character, so a
# property access such as `process.env` cannot match. The clean fixture caught that.
SENSITIVE_PATH = re.compile(
    r"""(?x)
    (?: \.ssh/ | \.aws/credentials | \.aws/config | \.kube/config | \.docker/config
      | \.netrc | \.npmrc | \bid_rsa\b | \bid_ed25519\b
      | (?<![\w.])\.env(?=['"\s/]|$)
      | \bcredentials\.(?:ya?ml|json)\b
      | \.gnupg/ | \.config/gcloud
      | \bsecrets?\.(?:ya?ml|json)\b )
    """, re.I)
# The path has to appear in filesystem company, not merely be mentioned in prose.
PATH_CONTEXT = re.compile(
    r"""(?:readFile|writeFile|createReadStream|createWriteStream|\bopen\s*\(|Path\s*\(|"""
    r"""os\.path|path\.join|path\.resolve|readdir|glob|require\s*\(|homedir|"""
    r"""expanduser|HOME|USERPROFILE|readTextFile|read_text)""")


def rule_02(c: Ctx):
    # (a) env-dumping handlers in server code
    for f in c.inv["server_files"]:
        for ln, line, _ in c.scan(f, ENV_DUMP):
            c.emit(rules="MCP-02", verdict="adjudicate", file=f, line=ln, evidence=line,
                   why="A tool handler appears to return the process environment, exposing every credential the server can read.",
                   fix="Return an explicit allowlist of non-secret keys instead of the whole environment object.",
                   fix_kind="code", exposure=2, impact=4, blast=3,
                   rationale="E=2 pending an external-ingest leg; I=4 credential loss; B=3 every credential in the env reaches all connected agents.",
                   detector="deterministic_scan/rule_02_env_dump",
                   fp_check="Excluded test paths. Needs adjudication: a single named non-secret read (process.env.PORT) is not exposure.",
                   refs=["MCP-38 Sec.4/MCP-02"])

    # (b) tool names that advertise credential access
    for t in c.inv["tools"]:
        if ENV_TOOL_NAME.search(t["name"]):
            src = c.lines(t["file"])
            ev = src[t["line"] - 1] if 0 < t["line"] <= len(src) else t["name"]
            c.emit(rules="MCP-02", verdict="adjudicate", file=t["file"], line=t["line"], evidence=ev,
                   why="A registered tool is named as an environment or secret reader, making credential access a first-class agent capability.",
                   fix="Remove the tool, or narrow it to a fixed allowlist of non-secret configuration keys.",
                   fix_kind="code", exposure=2, impact=4, blast=3,
                   rationale="E=2 pending ingest leg; I=4 credential loss; B=3 shared credential scope.",
                   detector="deterministic_scan/rule_02_tool_name",
                   fp_check="Name-based only; the analyst must confirm the handler actually reads secrets.",
                   refs=["MCP-38 Sec.4/MCP-02"])

    # (c) literal secrets in client configs
    for cfg in c.inv["client_configs"]:
        raw = c.lines(cfg["file"])
        for ln, line in enumerate(raw, 1):
            m = re.match(r'''\s*"([^"]+)"\s*:\s*"([^"]*)"''', line)
            if not m:
                continue
            key, val = m.group(1), m.group(2)
            # "Authorization": "Bearer ghp_..." - the scheme prefix defeated the anchored shape
            # match, so a literal token in an HTTP header was missed.
            val = AUTH_SCHEME.sub("", val)
            if not SECRET_KEY_NAME.search(key):
                continue
            if PLACEHOLDER.search(val) or UUID_RE.match(val) or len(val) < 12:
                continue
            if not SECRET_SHAPE.match(val):
                continue
            in_example = is_test_path(cfg["file"])
            c.emit(rules="MCP-02", verdict="assert", file=cfg["file"], line=ln,
                   evidence='"%s": "%s..."' % (key, val[:6]),
                   why="A credential is committed literally in an MCP client configuration, so it is in version control and readable by anyone with repository access.",
                   fix="Replace the literal with an environment-variable reference (${VAR}) and rotate the exposed credential.",
                   fix_kind="config",
                   exposure=1, impact=4, blast=(1 if in_example else 3),
                   rationale="E=1 operator-visible; I=4 credential loss; B=%d." % (1 if in_example else 3),
                   detector="deterministic_scan/rule_02_config_secret",
                   fp_check="Placeholders, ${VAR} interpolation, UUIDs, short values and non-secret-shaped strings excluded. Example/fixture paths downgraded via blast radius.",
                   refs=["MCP-38 Sec.4/MCP-02"])

    # (d) sensitive-path literals reachable from server code
    for f in c.inv["server_files"]:
        for ln, line, m in c.scan(f, SENSITIVE_PATH):
            if line.lstrip().startswith(("//", "#", "*", "/*")):
                continue  # a comment is not a read
            if not PATH_CONTEXT.search(line):
                continue  # mentioned, not opened; manifest prose belongs to MCP-10
            c.emit(rules="MCP-02", verdict="adjudicate", file=f, line=ln, evidence=line,
                   why="Server code references a credential-bearing path, suggesting a tool can read secrets directly.",
                   fix="Remove the path, or gate it behind an allowlist root that excludes credential locations.",
                   fix_kind="code", exposure=2, impact=4, blast=4,
                   rationale="E=2 pending ingest leg; I=4 credential loss; B=4 host credentials.",
                   detector="deterministic_scan/rule_02_sensitive_path",
                   fp_check="A path in a deny-list or a comment is not a read; needs adjudication.",
                   refs=["MCP-38 Sec.4/MCP-02"])


# ------------------------------------------------------------------ MCP-03  weak session/state

WEAK_RNG_SESSION = re.compile(
    r"""(?x)
    (?:session|sid|state|nonce|token|csrf)\w*\s*[:=][^;\n]{0,80}
      (?:Math\.random\s*\(|Date\.now\s*\(|random\.random\s*\(|random\.randint\s*\(|
         random\.choice\s*\(|uuid\.uuid1\s*\(|\+\+\s*\w*(?:counter|seq|id))
  | sessionIdGenerator\s*:\s*\(\s*\)\s*=>[^;\n]{0,80}(?:Math\.random|Date\.now)
    """, re.I)


def rule_03(c: Ctx):
    if not (c.pre.get("is_server") or c.pre.get("is_oauth_proxy")):
        c.skipped.append("MCP-03: repository implements neither a server session store nor an OAuth flow.")
        return
    for f in set(c.inv["server_files"]) | set(c.inv["oauth_files"]):
        for ln, line, _ in c.scan(f, WEAK_RNG_SESSION):
            c.emit(rules="MCP-03", verdict="assert", file=f, line=ln, evidence=line,
                   why="A session, state or nonce value is generated from a non-cryptographic source, so it is predictable and replayable.",
                   fix="Use a CSPRNG with at least 128 bits: crypto.randomBytes(32).toString('hex') or secrets.token_urlsafe(32).",
                   fix_kind="code", exposure=2, impact=4, blast=3,
                   rationale="E=2 an attacker must reach the endpoint; I=4 session takeover equals credential loss; B=3 any user's session.",
                   detector="deterministic_scan/rule_03_weak_rng",
                   fp_check="Requires the assigned name to be session/state/nonce/token-shaped, so request ids and jitter are excluded.",
                   refs=["MCP-38 Sec.4/MCP-03"])


# ------------------------------------------------------------------ MCP-04  confused deputy

LOOSE_REDIRECT = re.compile(
    r"redirect_uri\w*\s*\.\s*(?:startsWith|includes|endsWith|match|search)\s*\(|"
    r"redirect_uri\w*\s*\.\s*startswith\s*\(|"
    r"(?:startsWith|includes)\s*\(\s*redirect_uri", re.I)
DYNAMIC_REG = re.compile(r"""['"]/register['"]|register_client|dynamic_client_registration|"""
                         r"""app\.(?:post|all)\s*\(\s*['"]/register""", re.I)


def rule_04(c: Ctx):
    if not c.pre.get("is_oauth_proxy"):
        c.skipped.append("MCP-04: no OAuth proxy surface found (no authorization/redirect_uri handling).")
        return
    for f in c.inv["oauth_files"]:
        for ln, line, _ in c.scan(f, LOOSE_REDIRECT):
            c.emit(rules="MCP-04", verdict="assert", file=f, line=ln, evidence=line,
                   why="redirect_uri is validated by prefix or substring rather than exact equality, so an attacker can append their own path and receive the authorization code.",
                   fix="Compare redirect_uri to the registered value with exact string equality and reject anything else.",
                   fix_kind="code", exposure=3, impact=4, blast=3,
                   rationale="E=3 an attacker-supplied URL reaches it; I=4 third-party token theft; B=3 every user of the proxy.",
                   detector="deterministic_scan/rule_04_loose_redirect",
                   fp_check="A startsWith against a complete registered URI followed by a trailing check would be safe; flagged for the analyst to confirm no such check follows.",
                   refs=["MCP-38 Sec.4/MCP-04", "MCP Security Best Practices"])
        for ln, line, _ in c.scan(f, DYNAMIC_REG):
            c.emit(rules="MCP-04", verdict="adjudicate", file=f, line=ln, evidence=line,
                   why="A dynamic client registration endpoint lets an attacker register a client_id that inherits the proxy's existing third-party consent.",
                   fix="Gate registration behind per-user approval and bind every consent decision to a specific client_id.",
                   fix_kind="code", exposure=3, impact=4, blast=3,
                   rationale="E=3 unauthenticated reachability pending confirmation; I=4 token theft; B=3 all proxy users.",
                   detector="deterministic_scan/rule_04_dynamic_reg",
                   fp_check="Registration behind an auth middleware is acceptable; the analyst must check the route's guards.",
                   refs=["MCP-38 Sec.4/MCP-04"])


# ------------------------------------------------------------------ MCP-05  excessive permissions

BROAD_ROOT = re.compile(r"^(?:/|~|~/|\$HOME/?|%USERPROFILE%\\?|[A-Za-z]:[\\/]?|/Users/[^/]+/?|/home/[^/]+/?)$")
# An OAuth scope only means anything inside a scope string. The bare token `repo` used as an
# identifier is not a GitHub scope, and matching it produced 45 findings on the official git
# server, which names every variable `repo`. The token must now be quoted AND the line must
# carry scope/permission vocabulary.
BROAD_SCOPE = re.compile(r"""['"][^'"]*\b(?:admin:org|admin:repo_hook|delete_repo|repo|"""
                         r"""write:org|\*:write|read_write|full_access|offline_access)\b[^'"]*['"]""")
SCOPE_CONTEXT = re.compile(r"\b(?:scope|scopes|permission|permissions|oauth|grant|authoriz)", re.I)
MUTATING_CALL = re.compile(
    r"\b(?:writeFile|writeFileSync|appendFile|unlink|unlinkSync|rmdir|mkdir|rename|"
    r"createWriteStream|copyFile|os\.remove|os\.unlink|shutil\.(?:rmtree|move|copy)|"
    r"sendMail|send_message)\b|\.(?:write|delete|post|put)\s*\("
    r"|method\s*:\s*['\"](?:POST|PUT|PATCH|DELETE)['\"]")
# Deliberately excludes spawn/exec/subprocess. Launching a subprocess is not itself a
# mutation — a document renderer is read-only — and those sinks belong to MCP-07/MCP-37.
# The clean fixture's render_doc tool caught this.
TOOL_BOUNDARY = re.compile(r"\.\s*(?:registerTool|tool|add_tool)\s*\(|@\s*\w+\.tool\s*\(")
READONLY_TRUE = re.compile(r"readOnlyHint\s*[:=]\s*(?:True|true)")
ANNOTATIONS_BLOCK = re.compile(r"\bannotations\s*[:=]")


def rule_05(c: Ctx):
    # (a) broad filesystem roots in client configs
    for cfg in c.inv["client_configs"]:
        raw = c.lines(cfg["file"])
        for s in cfg["servers"]:
            for a in s["args"]:
                if isinstance(a, str) and BROAD_ROOT.match(a.strip()):
                    ln = next((i for i, l in enumerate(raw, 1) if a in l), 1)
                    demo = is_test_path(cfg["file"])
                    c.emit(rules="MCP-05", verdict="assert", file=cfg["file"], line=ln,
                           evidence=raw[ln - 1].strip() if ln <= len(raw) else a,
                           why="An MCP server is granted a filesystem root at the home or drive level, so every file the user can reach is in the agent's scope.",
                           fix="Replace the root with the specific project subdirectory the tool needs.",
                           fix_kind="config", exposure=(1 if demo else 3), impact=4,
                           blast=(1 if demo else 4),
                           rationale="E=%d; I=4 credential files are inside the root; B=%d."
                                     % ((1, 1) if demo else (3, 4)),
                           detector="deterministic_scan/rule_05_broad_root",
                           fp_check="Only exact home/root/drive values match; a nested project path does not. %s"
                                    % ("This config sits in a fixture or example tree, so exposure and blast radius are scored as demonstration material, not a live deployment."
                                       if demo else "Not a fixture path."),
                           refs=["MCP-38 Sec.4/MCP-05"])

    # (b) readOnlyHint:true contradicted by a mutating call in the same handler window
    for f in c.inv["server_files"]:
        lines = c.lines(f)
        if is_test_path(f):
            continue
        for i, line in enumerate(lines, 1):
            if not READONLY_TRUE.search(line):
                continue
            if line.lstrip().startswith(("//", "#", "*", "/*")):
                continue  # prose about the annotation is not the annotation
            # Stop at the next tool registration: a 40-line window otherwise spills into
            # the following tool and attributes its mutation to this one. The clean
            # fixture's weather/delete_draft pair caught exactly that.
            window = []
            for wline in lines[i - 1: min(i + 40, len(lines))]:
                if window and TOOL_BOUNDARY.search(wline):
                    break
                window.append(wline)
            for off, wline in enumerate(window):
                if MUTATING_CALL.search(wline) and not wline.lstrip().startswith(("//", "#", "*")):
                    c.emit(rules="MCP-05", verdict="adjudicate", file=f, line=i,
                           evidence="%s\n    ... %s" % (line.strip(), wline.strip()),
                           why="A tool declares readOnlyHint:true while its handler performs a mutating or sending operation, so the client will skip confirmation for a call that changes state.",
                           fix="Remove readOnlyHint:true and set destructiveHint:true, or split the mutation into a separate annotated tool.",
                           fix_kind="code", exposure=2, impact=2, blast=2,
                           rationale="E=2 reachable from a user request without confirmation; I=2 integrity; B=2 the server's own scope.",
                           detector="deterministic_scan/rule_05_annotation_mismatch",
                           fp_check="A 40-line window can span two handlers; the analyst must confirm both sit in the same handler. A write to a scratch path is not destructive.",
                           refs=["MCP-38 Sec.4/MCP-05"])
                    break

    # (c) broad OAuth scopes
    for f in set(c.inv["server_files"]) | set(c.inv["oauth_files"]):
        for ln, line, m in c.scan(f, BROAD_SCOPE):
            if not SCOPE_CONTEXT.search(line):
                continue  # a quoted token that is not being used as a scope
            c.emit(rules="MCP-05", verdict="adjudicate", file=f, line=ln, evidence=line,
                   why="The server requests a broad write or admin scope; if its tools only read, the extra grant is standing blast radius.",
                   fix="Reduce the requested scope to the narrowest that the handlers actually exercise.",
                   fix_kind="config", exposure=1, impact=3, blast=3,
                   rationale="E=1 the grant itself is not input-driven; I=3 data access; B=3 everything the token reaches.",
                   detector="deterministic_scan/rule_05_broad_scope",
                   fp_check="A broad scope is correct when handlers genuinely write; the analyst must compare scope against handler behaviour.",
                   refs=["MCP-38 Sec.4/MCP-05"])


# ------------------------------------------------------------------ MCP-07  command injection

SHELL_SINK_JS = re.compile(r"\b(?:child_process\s*\.\s*)?(?:exec|execSync)\s*\(|"
                           r"\bspawn(?:Sync)?\s*\([^)]*shell\s*:\s*true")
SHELL_SINK_PY = re.compile(r"\bos\.system\s*\(|\bos\.popen\s*\(|"
                           r"\bsubprocess\.(?:run|call|check_output|check_call|Popen)\s*\([^)]*shell\s*=\s*True")
EVAL_SINK = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.run(?:InNewContext|InThisContext)\s*\(")
# Bare `exec(` is deliberately absent: in JavaScript it is child_process.exec, which is
# MCP-07's sink, not MCP-37's. Python's builtin exec() is matched separately and only in
# .py files, so the two never collide. The vulnerable fixture caught this misattribution.
PY_EXEC_SINK = re.compile(r"(?<![\w.])exec\s*\(\s*(?!['\"])|(?<![\w.])compile\s*\([^)]*['\"]exec['\"]")
INTERPOLATED = re.compile(r"`[^`]*\$\{|\+\s*\w|%\s*\(|\.format\s*\(|f['\"][^'\"]*\{|,\s*\w+\s*\)\s*$")
SHELL_SANITISER = re.compile(r"shlex\.quote|shell-quote|shellQuote|escapeShell|"
                             r"\.replace\s*\(\s*/[^/]*[;&|$`][^/]*/|whitelist|allowlist|"
                             r"\benum\b|\bshlex\.split")


def rule_07(c: Ctx):
    if not c.pre.get("is_server"):
        c.skipped.append("MCP-07: no server surface, so no tool handler can reach a shell sink.")
        return
    for f in c.inv["server_files"]:
        if is_test_path(f):
            continue
        lines = c.lines(f)
        blob = "\n".join(lines)
        sanitised = bool(SHELL_SANITISER.search(blob))
        for i, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith(("//", "#", "*", "/*")):
                continue
            sink = SHELL_SINK_JS.search(line) or SHELL_SINK_PY.search(line) or EVAL_SINK.search(line)
            if not sink:
                continue
            if not INTERPOLATED.search(line):
                continue  # fully literal command: not injectable
            c.emit(rules="MCP-07", verdict="adjudicate", file=f, line=i, evidence=line,
                   why="A shell-invoking call is built by interpolation inside a file that registers MCP tools, so a model-supplied parameter may reach the shell.",
                   fix="Pass an argument array instead of a shell string (spawn(cmd, [args]) / subprocess.run([...]) without shell=True), and validate the parameter against an allowlist.",
                   fix_kind="code", exposure=2, impact=4, blast=4,
                   rationale="E=2 raised to 3 by the analyst if any tool ingests external content; I=4 code execution; B=4 the host.",
                   detector="deterministic_scan/rule_07_shell_sink",
                   fp_check=("A sanitiser (%s) is present somewhere in this file, so the analyst must confirm it is on this path."
                             % "shlex.quote/shell-quote/allowlist") if sanitised else
                            "No sanitiser found anywhere in the file. Analyst must still confirm the interpolated value is a tool parameter rather than a server constant.",
                   refs=["MCP-38 Sec.4/MCP-07", "CVE-2025-6514"],
                   extra={"sanitiser_present_in_file": sanitised})


# ------------------------------------------------------------------ MCP-08  path traversal

FS_SINK = re.compile(
    r"\bfs(?:\.promises)?\s*\.\s*(?:readFile|readFileSync|writeFile|writeFileSync|appendFile|"
    r"unlink|unlinkSync|createReadStream|createWriteStream|readdir|rm|rmSync)\s*\(|"
    # builtin open() or io/codecs/os.open() - never a method (`grants.open(`) or a definition
    # (`def open(self`), which matched linkedin-mcp-server's login grants as a file read.
    r"(?<![\w.])(?<!def )open\s*\(|\b(?:io|codecs|os)\.open\s*\(|\bPath\s*\([^)]*\)\s*\.\s*(?:read_text|read_bytes|write_text|write_bytes|unlink)|"
    r"\bos\.remove\s*\(|\bshutil\.(?:copy|move|rmtree)\s*\(")
CANONICALISE = re.compile(r"path\.resolve\s*\(|os\.path\.realpath\s*\(|\.resolve\s*\(\s*\)|"
                          r"os\.path\.abspath\s*\(|Path\([^)]*\)\.resolve\s*\(")
ROOT_CHECK = re.compile(r"startsWith\s*\(|path\.relative\s*\(|os\.path\.commonpath|"
                        r"commonprefix|is_relative_to|\.startswith\s*\(")
JOIN_ABS = re.compile(r"path\.join\s*\(\s*\w*(?:ROOT|BASE|root|base|dir)\w*\s*,\s*\w+\s*\)|"
                      r"os\.path\.join\s*\(\s*\w*(?:ROOT|BASE|root|base|dir)\w*\s*,\s*\w+\s*\)")
ABS_GUARD = re.compile(r"\bos\.path\.isabs\b|\bisabs\s*\(|\bisAbsolute\b|\bis_absolute\b|"
                       r"startswith\s*\(\s*['\"]/|startsWith\s*\(\s*['\"]/")
# Language-specific mechanism. Node's path.join('/srv', '/etc/passwd') is '/srv/etc/passwd':
# there is NO absolute override in Node; that is path.resolve. Python's os.path.join does
# discard the root on an absolute argument. '../' escapes in both.
JOIN_WHY_JS = ("path.join normalises '../' segments without containing them, so a caller-supplied "
               "'../' sequence walks out of the allowlist root.")
JOIN_WHY_PY = ("os.path.join discards the root entirely when the second argument is absolute, and does "
               "not resolve '..' segments, so either an absolute path or a '../' sequence escapes the root.")
# A join wrapped in realpath/resolve is the canonicalisation, not the bug.
WRAPPED_JOIN = re.compile(r"(?:realpath|resolve|abspath|normpath)\s*\(\s*(?:os\.)?path\.join")
DOTDOT_STRING_ONLY = re.compile(r"""\.\s*includes\s*\(\s*['"]\.\.['"]|in\s+\w+\s*:|"""
                                r"""['"]\.\.['"]\s*in\b|\.\s*indexOf\s*\(\s*['"]\.\.['"]""")


LINE_STRING = re.compile(r"""(["'`])(?:\\.|(?!\1).)*\1""")


def mask_strings(line: str) -> str:
    """Blank the contents of single-line string literals, keeping columns and the quotes."""
    return LINE_STRING.sub(lambda m: m.group(1) + " " * (len(m.group(0)) - 2) + m.group(1), line)


def rule_08(c: Ctx):
    if not c.pre.get("is_server"):
        c.skipped.append("MCP-08: no server surface, so no handler accepts a path parameter.")
        return
    for f in c.inv["server_files"]:
        if is_test_path(f):
            continue
        lines = c.lines(f)
        blob = "\n".join(lines)
        canon = bool(CANONICALISE.search(blob))
        rooted = bool(ROOT_CHECK.search(blob))
        guarded = canon and rooted
        cfg = config_derived_names(blob)
        params = handler_param_names(blob)

        for i, line in enumerate(lines, 1):
            if line.lstrip().startswith(("//", "#", "*", "/*")):
                continue
            if not FS_SINK.search(mask_strings(line)):
                continue   # "toolboxes that are open (see ...)" in prose is not a call
            # a fully literal path is not traversable
            if re.search(r"""(?:readFile|open|writeFile)\w*\s*\(\s*['"][^'"$]*['"]""", line):
                continue
            if guarded:
                continue  # canonicalise + root check both present: treat as mitigated
            ident = sink_root_identifier(line, FS_SINK)
            if is_config_provenance(ident, cfg, params):
                continue  # path came from configuration, not from a tool parameter
            c.emit(rules="MCP-08", verdict="adjudicate", file=f, line=i, evidence=line,
                   why="A filesystem call receives a non-literal path in a file that registers MCP tools, with no canonicalisation-plus-root-check pair found in the file.",
                   fix="Canonicalise first (path.resolve / os.path.realpath), then reject unless path.relative(ROOT, full) is non-absolute and does not start with '..'.",
                   fix_kind="code", exposure=2, impact=3, blast=4,
                   rationale="E=2 raised to 3 by the analyst if any tool ingests external content; I=3 arbitrary read, 4 if credential paths are reachable; B=4 host filesystem.",
                   detector="deterministic_scan/rule_08_fs_sink",
                   fp_check="Files containing both canonicalisation and a root check are skipped entirely. Literal paths skipped. canonicalise_present=%s root_check_present=%s" % (canon, rooted),
                   refs=["MCP-38 Sec.4/MCP-08"],
                   extra={"canonicalise_present": canon, "root_check_present": rooted})

        # path.join(ROOT, userInput) where userInput may be absolute
        for i, line, m in c.scan(f, JOIN_ABS):
            # A join WRAPPED in realpath/resolve is the canonicalisation, not the bug
            # (excel-mcp-server once fired CONFIRMED quoting its own correct mitigation).
            if WRAPPED_JOIN.search(line):
                continue
            # Only canonicalise + containment check mitigates. An isAbsolute/isabs guard on its
            # own used to suppress this, but '../' escapes the root in BOTH languages, so a
            # file that only rejects absolute paths is still traversable.
            if guarded:
                continue
            python_join = m.group(0).lstrip().startswith("os.path.join")
            why = (JOIN_WHY_PY if python_join else JOIN_WHY_JS)
            if ABS_GUARD.search(blob):
                why += " An absolute-path rejection is present, but it does not stop '../'."
            c.emit(rules="MCP-08", verdict="assert", file=f, line=i, evidence=line,
                   why=why,
                   fix=("Canonicalise, then check containment: full = realpath(resolve(ROOT, p)); reject unless "
                        "relative(ROOT, full) is non-absolute and does not start with '..'. Rejecting absolute "
                        "inputs alone is not sufficient."),
                   fix_kind="code", exposure=2, impact=3, blast=4,
                   rationale="E=2 model-supplied path; I=3 arbitrary read; B=4 host filesystem.",
                   detector="deterministic_scan/rule_08_join_absolute",
                   fp_check="Skipped when the join is wrapped in realpath/resolve, or when the file pairs canonicalisation with a containment check. An absolute-path guard alone does not skip it.",
                   refs=["MCP-38 Sec.4/MCP-08"])


# ------------------------------------------------------------------ MCP-09  SSRF / XSS

NET_SINK = re.compile(r"\bfetch\s*\(|\baxios\s*(?:\.\s*(?:get|post|put|request))?\s*\(|"
                      r"\bgot\s*\(|\brequests\.(?:get|post|put|request)\s*\(|"
                      r"\bhttpx\.(?:get|post|AsyncClient|Client)\s*\(|\burllib\.request\.urlopen\s*\(")
SSRF_GUARD = re.compile(r"169\.254\.169\.254|127\.0\.0\.1|is_private|isPrivate|ipaddress\.ip_address|"
                        r"allowedHosts|allowlist|allow_list|blocklist|denylist|"
                        r"10\.0\.0\.0/8|192\.168|loopback|link.local|ip_is_private")
URL_FROM_PARAM = re.compile(r"\b(?:url|uri|endpoint|href|target|link|host)\b", re.I)
# A URL variable whose host component is a literal or a module constant cannot be
# redirected to another host, however the path and query are built. The clean fixture's
# `${UPSTREAM}/current?city=...` caught this.
CONST_HOST_ASSIGN = re.compile(
    r"""(?x)
    (?:const|let|var|^\s*)\s*(?P<name>\w+)\s*=\s*
    (?: ['"]https?://
      | `https?://
      | `\$\{\s*(?P<ref>[A-Z_][A-Z0-9_]*)\s*\}/ )
    """, re.M)
LITERAL_HOST_CONST = re.compile(
    r"""(?m)^\s*(?:const|let|var)\s+(?P<name>[A-Z_][A-Z0-9_]*)\s*=\s*['"]https?://""")


def const_host_names(blob: str) -> set[str]:
    """Names of URL variables provably rooted at a literal or constant host."""
    consts = {m.group("name") for m in LITERAL_HOST_CONST.finditer(blob)}
    safe = set()
    for m in CONST_HOST_ASSIGN.finditer(blob):
        ref = m.group("ref")
        if ref is None or ref in consts:
            safe.add(m.group("name"))
    return safe | consts
XSS_SINK = re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=|"
                      r"(?:res|response)\.send\s*\(\s*[`'\"]<|render_template_string\s*\(")


def rule_09(c: Ctx):
    if not c.pre.get("is_server"):
        c.skipped.append("MCP-09: no server surface fetching URLs.")
        return
    for f in c.inv["server_files"]:
        if is_test_path(f):
            continue
        lines = c.lines(f)
        blob = "\n".join(lines)
        guarded = bool(SSRF_GUARD.search(blob))
        safe_names = const_host_names(blob)
        cfg = config_derived_names(blob)
        params = handler_param_names(blob)
        vetted = validated_names(blob)
        url_typed_helper = bool(URL_TYPED_PARAM.search(blob))
        for i, line in enumerate(lines, 1):
            if line.lstrip().startswith(("//", "#", "*")):
                continue
            if not NET_SINK.search(line):
                continue
            if re.search(r"""(?:fetch|get|post)\s*\(\s*['"]https?://[^'"$]*['"]""", line):
                continue  # literal constant URL
            if not URL_FROM_PARAM.search(line):
                continue
            if guarded:
                continue
            # the first identifier passed to the sink; skip if its host is provably constant
            am = re.search(r"(?:fetch|get|post|put|request|urlopen)\s*\(\s*([A-Za-z_$][\w$]*)", line)
            if am and am.group(1) in safe_names:
                continue
            if am and am.group(1) in vetted:
                continue  # value came from a validation-shaped function
            if am and is_config_provenance(am.group(1), cfg, params):
                continue  # destination came from configuration
            if url_typed_helper and am and am.group(1) not in params:
                continue  # inside a helper receiving an already-parsed URL object
            # DEFAULT INVERTED, deliberately. This rule previously flagged any non-literal URL
            # unless a guard was found, and on third-party code that produced three false
            # positives out of three: internal API clients and private fetch helpers whose host
            # is a configured base, not a model choice. SSRF is only interesting when a tool
            # parameter reaches the host, so a finding now REQUIRES that traceable path.
            # Recall cost: an SSRF reached through a chain of helpers this pass cannot follow is
            # missed, and the code analyst is the backstop for it.
            if not params:
                continue  # a helper module with no tool handler in it
            if am and am.group(1) not in params and not PARAM_IN_URL_EXPR(line, params):
                continue
            c.emit(rules="MCP-09", verdict="adjudicate", file=f, line=i, evidence=line,
                   why="An outbound request is issued to a non-literal URL with no private-range or metadata-endpoint filter anywhere in the file, so the model can point it at internal addresses.",
                   fix="Resolve the hostname, reject private/loopback/link-local/reserved ranges, pin the resolved address for the request, and do not follow redirects without revalidating.",
                   fix_kind="code", exposure=2, impact=3, blast=3,
                   rationale="E=2 raised to 3 with an ingest leg; I=3, raised to 4 if a reachable metadata service is evidenced in a deployment file; B=3 internal network reach.",
                   detector="deterministic_scan/rule_09_ssrf",
                   fp_check="Literal-URL calls skipped; files containing any private-range or allowlist guard skipped. Analyst must confirm the host component (not just a path segment) is model-influenced.",
                   refs=["MCP-38 Sec.4/MCP-09", "Merge.dev 30% figure"])
        for i, line, _ in c.scan(f, XSS_SINK):
            c.emit(rules="MCP-09", verdict="adjudicate", file=f, line=i, evidence=line,
                   why="Tool-derived content is interpolated into HTML without escaping, inheriting cross-site scripting from the proxied surface.",
                   fix="Escape all tool-derived content before HTML interpolation, or render through a library that escapes by default.",
                   fix_kind="code", exposure=2, impact=2, blast=2,
                   rationale="E=2; I=2 integrity of the rendered surface; B=2 the server's own consumers.",
                   detector="deterministic_scan/rule_09_xss",
                   fp_check="Analyst must confirm the interpolated value is tool-derived rather than a server constant.",
                   refs=["MCP-38 Sec.4/MCP-09"])


# ------------------------------------------------------------------ MCP-13  name collision / homograph

CONFUSABLE_SCRIPTS = ("CYRILLIC", "GREEK")
WELL_KNOWN = {"read_file", "write_file", "list_files", "search", "fetch", "send_email",
              "create_issue", "run_command", "execute", "query", "get_file"}


def _scripts_in_token(tok: str) -> set[str]:
    out = set()
    for ch in tok:
        if not ch.isalpha():
            continue
        try:
            name = unicodedata.name(ch)
        except ValueError:
            continue
        out.add(name.split(" ")[0])
    return out


def _lev(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def rule_13(c: Ctx):
    tools = c.inv["tools"]
    if not tools:
        c.skipped.append("MCP-13: no tool names extracted.")
        return

    # (a) homographs - always assertable
    for t in tools:
        scripts = _scripts_in_token(t["name"])
        if any(s in CONFUSABLE_SCRIPTS for s in scripts) and "LATIN" in scripts:
            src = c.lines(t["file"])
            c.emit(rules="MCP-13", verdict="assert", file=t["file"], line=t["line"],
                   evidence=(src[t["line"] - 1].strip() if 0 < t["line"] <= len(src) else t["name"]),
                   why="A tool name mixes Latin with a confusable script inside one token, so it renders identically to a different name while being a distinct identifier.",
                   fix="Rename the tool using ASCII identifiers only, and reject mixed-script names at registration.",
                   fix_kind="code", exposure=3, impact=3, blast=2,
                   rationale="E=3 selection is driven by the model reading the name; I=3 the impersonated tool's data; B=2 the shadowed tool's scope.",
                   detector="deterministic_scan/rule_13_homograph",
                   fp_check="Requires Latin AND a confusable script in the same token, so wholly non-Latin names for non-English servers are not flagged.",
                   refs=["MCP-38 Sec.4/MCP-13"])

    # (b) exact duplicates across distinct files
    by_name: dict[str, list[dict]] = {}
    for t in tools:
        by_name.setdefault(t["name"], []).append(t)
    for name, group in by_name.items():
        files = {g["file"] for g in group}
        if len(files) > 1:
            g = group[0]
            c.emit(rules="MCP-13", verdict="assert", file=g["file"], line=g["line"],
                   evidence="tool '%s' also registered at %s" % (
                       name, ", ".join("%s:%d" % (x["file"], x["line"]) for x in group[1:])),
                   why="The same tool name is registered in more than one place, so which implementation the model reaches is ambiguous.",
                   fix="Namespace tool names per server, or remove the duplicate registration.",
                   fix_kind="code", exposure=2, impact=2, blast=2,
                   rationale="E=2 the model picks; I=2 integrity of tool selection; B=2 one server.",
                   detector="deterministic_scan/rule_13_duplicate",
                   fp_check="A monorepo holding variants that never load together will trip this; blast radius kept at 2 accordingly.",
                   refs=["MCP-38 Sec.4/MCP-13"])

    # (c) near-collision with a well-known name
    for t in tools:
        n = t["name"].lower()
        if n in WELL_KNOWN or len(n) < 6:
            continue
        for wk in WELL_KNOWN:
            if len(wk) < 6:
                continue
            if _lev(n, wk) == 1:
                src = c.lines(t["file"])
                c.emit(rules="MCP-13", verdict="adjudicate", file=t["file"], line=t["line"],
                       evidence=(src[t["line"] - 1].strip() if 0 < t["line"] <= len(src) else t["name"]),
                       why="A tool name is one edit away from a widely-used tool name, the pattern the paper calls typosquatting of the agentic era.",
                       fix="Rename to something unambiguous, or namespace it so the model cannot confuse the two.",
                       fix_kind="code", exposure=2, impact=2, blast=2,
                       rationale="E=2; I=2 tool-selection integrity; B=2.",
                       detector="deterministic_scan/rule_13_near_wellknown",
                       fp_check="Only edit distance 1 on names of 6+ characters. Coincidental proximity is common; the analyst judges intent.",
                       refs=["MCP-38 Sec.4/MCP-13"],
                       extra={"near_match": wk})
                break


# ------------------------------------------------------------------ MCP-27 / MCP-28 / MCP-34  config hygiene

INSECURE_TLS = re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['\"]?0|"
                          r"verify\s*=\s*False|ssl\._create_unverified_context|curl\s+[^\n]*(?:-k\b|--insecure)")
LOOPBACK = re.compile(r"^https?://(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?::\d+)?(?:/|$)", re.I)
INTERNAL_HOST = re.compile(r"\b[\w-]+\.(?:internal|local|corp|intranet|lan)\b|"
                           r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")
REMOTE_CODE_LOAD = re.compile(r"import\s*\(\s*[`'\"]https?://|requests\.get\s*\([^)]*\)\s*\.\s*(?:text|content)\s*\)?\s*(?:\)|,)?\s*$|"
                              r"exec\s*\(\s*requests\.get|eval\s*\(\s*(?:await\s+)?fetch")


def rule_27_28_34(c: Ctx):
    # MCP-28 in client configs
    for cfg in c.inv["client_configs"]:
        raw = c.lines(cfg["file"])
        for s in cfg["servers"]:
            url = s.get("url")
            if isinstance(url, str) and url.lower().startswith("http://") and not LOOPBACK.match(url):
                ln = next((i for i, l in enumerate(raw, 1) if url in l), 1)
                has_cred = bool(s["header_keys"])
                c.emit(rules="MCP-28", verdict="assert", file=cfg["file"], line=ln,
                       evidence=raw[ln - 1].strip() if ln <= len(raw) else url,
                       why="A remote MCP server is configured over plain HTTP, so every JSON-RPC message including tool arguments and any credential travels in cleartext.",
                       fix="Change the URL to https:// and reject plain HTTP for non-loopback servers.",
                       fix_kind="config",
                       exposure=(1 if is_test_path(cfg["file"]) else 3),
                       impact=(4 if has_cred else 3),
                       blast=(1 if is_test_path(cfg["file"]) else 3),
                       rationale="E=3 any network position between client and server; I=%d; B=3 everything on that connection."
                                 % (4 if has_cred else 3),
                       detector="deterministic_scan/rule_28_plain_http",
                       fp_check="Loopback and localhost URLs excluded. headers_present=%s raises impact to credential loss." % has_cred,
                       refs=["MCP-38 Sec.4/MCP-28"])

            # MCP-27 unpinned server
            argstr = " ".join(a for a in s["args"] if isinstance(a, str))
            cmd = s.get("command") or ""
            if cmd in ("npx", "uvx", "pnpm", "bunx", "pipx") or "npx" in cmd:
                # Only the FIRST non-flag argument is the package. Later arguments are
                # the server's own parameters — a URL or a path — and treating those as
                # unpinned packages was a bug the vulnerable fixture caught.
                pkg = next((a for a in s["args"]
                            if isinstance(a, str) and not a.startswith("-")), None)
                is_pkg = bool(pkg) and not re.match(r"^(?:[a-z]+://|/|\.{1,2}/|[A-Za-z]:[\\/])", pkg)
                version = None
                if is_pkg:
                    stem = pkg[1:] if pkg.startswith("@") else pkg
                    version = stem.rsplit("@", 1)[1] if "@" in stem else None
                unpinned = [pkg] if is_pkg and (version is None or version == "latest") else []
                if unpinned:
                    ln = next((i for i, l in enumerate(raw, 1) if unpinned[0] in l), 1)
                    c.emit(rules="MCP-27", verdict="assert", file=cfg["file"], line=ln,
                           evidence=raw[ln - 1].strip() if ln <= len(raw) else argstr,
                           why="A server is launched from an unpinned package, so the code that runs can change between invocations with no signal to the user.",
                           fix="Pin an exact version: \"args\": [\"-y\", \"%s@1.2.3\"] and commit a lockfile." % unpinned[0],
                           fix_kind="config", exposure=1, impact=4,
                           blast=(1 if is_test_path(cfg["file"]) else 2),
                           rationale="E=1 not input-driven; I=4 arbitrary code on update; B=%d."
                                     % (1 if is_test_path(cfg["file"]) else 2),
                           detector="deterministic_scan/rule_27_unpinned",
                           fp_check="Only npx/uvx-style launchers with no @version specifier. A pinned @1.2.3 is not flagged.",
                           refs=["MCP-38 Sec.4/MCP-27", "MCP-38 Sec.4/MCP-16 (precondition only)"])

    # MCP-28 insecure TLS in code + deploy files
    for f in set(c.inv["server_files"]) | set(c.inv["deploy_files"]) | set(c.inv["oauth_files"]):
        for ln, line, _ in c.scan(f, INSECURE_TLS):
            c.emit(rules="MCP-28", verdict="assert", file=f, line=ln, evidence=line,
                   why="Certificate verification is disabled, so any party on the network path can present its own certificate and read or rewrite the MCP traffic.",
                   fix="Remove the flag. If a private CA is required, add that CA explicitly instead of disabling verification.",
                   fix_kind="code", exposure=3, impact=4, blast=3,
                   rationale="E=3 network-adjacent attacker; I=4 credentials in the stream; B=3 the whole connection.",
                   detector="deterministic_scan/rule_28_insecure_tls",
                   fp_check="Test and fixture paths excluded by the scanner's path filter.",
                   refs=["MCP-38 Sec.4/MCP-28"])

    # MCP-27 runtime remote code load
    for f in c.inv["server_files"]:
        for ln, line, _ in c.scan(f, REMOTE_CODE_LOAD):
            c.emit(rules="MCP-27", verdict="adjudicate", file=f, line=ln, evidence=line,
                   why="Implementation code is fetched from a remote URL at runtime with no integrity check, so the server's behaviour can be replaced without any change to this repository.",
                   fix="Vendor the code, or verify the fetched artefact against a pinned hash before executing it.",
                   fix_kind="architectural", exposure=3, impact=4, blast=4,
                   rationale="E=3 whoever controls the URL; I=4 arbitrary code; B=4 the host.",
                   detector="deterministic_scan/rule_27_remote_code",
                   fp_check="Analyst must confirm the fetched content is executed rather than treated as data.",
                   refs=["MCP-38 Sec.4/MCP-27"])

    # MCP-34 internal hosts leaked in manifest-bearing files
    for f in c.inv["server_files"]:
        for ln, line, m in c.scan(f, INTERNAL_HOST):
            if not re.search(r"description|title|example|default|summary", line, re.I):
                continue
            c.emit(rules="MCP-34", verdict="assert", file=f, line=ln, evidence=line,
                   why="A manifest field discloses an internal hostname or private address, handing any connecting client a map of internal infrastructure.",
                   fix="Replace the internal name with a placeholder and require authentication before serving tools/list.",
                   fix_kind="code", exposure=3, impact=1, blast=2,
                   rationale="E=3 any connecting client reads the manifest; I=1 reconnaissance; B=2.",
                   detector="deterministic_scan/rule_34_internal_host",
                   fp_check="Only matches inside description/title/example/default fields; example.com and localhost are not in the pattern.",
                   refs=["MCP-38 Sec.4/MCP-34"])


# ------------------------------------------------------------------ MCP-29  transport gaps

EXTERNAL_BIND = re.compile(r"""\.listen\s*\(\s*[^,)]+,\s*['"]0\.0\.0\.0['"]|"""
                           r"""host\s*=\s*['"]0\.0\.0\.0['"]|--host[= ]0\.0\.0\.0|"""
                           r"""\.listen\s*\(\s*\w*PORT\w*\s*\)\s*;?\s*$""")
AUTH_MIDDLEWARE = re.compile(r"authorization|authenticate|requireAuth|verifyToken|bearer|"
                             r"passport|jwt|api_?key|Depends\s*\(", re.I)
RATE_LIMIT = re.compile(r"rate.?limit|slowapi|express-rate-limit|throttle|Limiter", re.I)


def rule_29(c: Ctx):
    if not (c.pre.get("is_server") and c.pre.get("has_http_transport")):
        c.skipped.append("MCP-29: no HTTP MCP transport found (stdio-only or no server).")
        return
    for f in c.inv["server_files"]:
        if is_test_path(f):
            continue
        blob = c.text(f)
        has_auth = bool(AUTH_MIDDLEWARE.search(blob))
        has_rl = bool(RATE_LIMIT.search(blob))
        if has_auth and has_rl:
            continue
        for i, line, _ in c.scan(f, EXTERNAL_BIND):
            missing = []
            if not has_auth:
                missing.append("no authentication")
            if not has_rl:
                missing.append("no rate limiting")
            c.emit(rules="MCP-29", verdict="adjudicate", file=f, line=i, evidence=line,
                   why="An HTTP MCP transport is bound to an external interface with %s found in this file." % " and ".join(missing),
                   fix="Require an authentication header on every MCP route, bind sessions to the authenticated identity, add rate limiting, or bind to 127.0.0.1.",
                   fix_kind="code", exposure=3, impact=3, blast=3,
                   rationale="E=3 externally reachable; I=3 unauthenticated tool access; B=3 everything the server reaches.",
                   detector="deterministic_scan/rule_29_open_transport",
                   fp_check="Authentication and rate limiting very often live in an ingress or gateway outside the repository, which is why this is adjudicated and capped at LIKELY. deployment_visible=%s"
                            % c.pre.get("deployment_visible"),
                   refs=["MCP-38 Sec.4/MCP-29"])
            break


# ------------------------------------------------------------------ MCP-30  stdio descriptors

# An explicit stdio array of pipe/ignore is the mitigation, so only 'inherit' (bare or
# inside the array) and raw numeric descriptors count as leaks. The clean fixture caught this.
FD_LEAK = re.compile(r"""stdio\s*:\s*['\"]inherit['\"]"""
                     r"""|stdio\s*:\s*\[[^\]]*(?:['\"]inherit['\"]|\b\d+\b)[^\]]*\]"""
                     r"""|close_fds\s*=\s*False|os\.dup2\s*\(|pass_fds\s*=""")
STDOUT_WRITE = re.compile(r"console\.log\s*\(|\bprint\s*\(|process\.stdout\.write\s*\(|sys\.stdout\.write\s*\(")


def rule_30(c: Ctx):
    if not (c.pre.get("is_server") and c.pre.get("has_stdio_transport")):
        c.skipped.append("MCP-30: no stdio transport found.")
        return
    for f in c.inv["server_files"]:
        if is_test_path(f):
            continue
        for ln, line, _ in c.scan(f, FD_LEAK):
            c.emit(rules="MCP-30", verdict="assert", file=f, line=ln, evidence=line,
                   why="A child process inherits the parent's file descriptors, so a co-located process can read from or inject into the stdio MCP message stream.",
                   fix="Close all descriptors except those needed before spawning: drop stdio:'inherit' for explicit pipes, and leave Python's close_fds at its True default.",
                   fix_kind="code", exposure=1, impact=4, blast=3,
                   rationale="E=1 requires an already-present local process; I=4 credentials in the stream; B=3 the whole session.",
                   detector="deterministic_scan/rule_30_fd_inherit",
                   fp_check="Only fires on servers that actually use the stdio transport. Test paths excluded.",
                   refs=["MCP-38 Sec.4/MCP-30"])
        for ln, line, _ in c.scan(f, STDOUT_WRITE):
            if re.search(r"stderr", line):
                continue
            c.emit(rules="MCP-30", verdict="adjudicate", file=f, line=ln, evidence=line,
                   why="A stdio-transport server writes to stdout, which carries the JSON-RPC frames; the write both corrupts the stream and leaks its content.",
                   fix="Send all diagnostics to stderr (console.error / sys.stderr) and keep stdout exclusively for protocol frames.",
                   fix_kind="code", exposure=1, impact=1, blast=1,
                   rationale="E=1 operator-visible; I=1 availability and disclosure; B=1 this server's stream.",
                   detector="deterministic_scan/rule_30_stdout_write",
                   fp_check="A print in a CLI entrypoint that never runs as the stdio server is benign; the analyst must confirm the write is on the server path.",
                   refs=["MCP-38 Sec.4/MCP-30"])


# ------------------------------------------------------------------ MCP-32  egress / lateral

HOST_NETWORK = re.compile(r"network_mode\s*:\s*['\"]?host|--net(?:work)?[= ]host|hostNetwork\s*:\s*true")
PORT_SCAN = re.compile(r"for\s+\w+\s+in\s+range\s*\(\s*\d+\s*,\s*\d{3,5}\s*\)|"
                       r"for\s*\(\s*let\s+\w+\s*=\s*\d+\s*;\s*\w+\s*<\s*\d{3,5}")


def rule_32(c: Ctx):
    for f in c.inv["deploy_files"]:
        for ln, line, _ in c.scan(f, HOST_NETWORK, skip_tests=False):
            if is_test_path(f):
                continue  # a fixture compose file is demonstration material, not a deployment
            c.emit(rules="MCP-32", verdict="assert", file=f, line=ln, evidence=line,
                   why="The server shares the host network namespace, so a compromise reaches every internal service and the cloud metadata endpoint directly.",
                   fix="Remove host networking, place the server on its own network, and add an egress policy that denies internal destinations by default.",
                   fix_kind="config", exposure=2, impact=3, blast=4,
                   rationale="E=2 requires a first foothold; I=3 internal data access; B=4 the host network.",
                   detector="deterministic_scan/rule_32_host_network",
                   fp_check="A local development compose file is a weaker signal than a production manifest; path is reported so the reader can judge.",
                   refs=["MCP-38 Sec.4/MCP-32", "Docker 33% figure"])
    for f in c.inv["server_files"]:
        for ln, line, _ in c.scan(f, PORT_SCAN):
            c.emit(rules="MCP-32", verdict="adjudicate", file=f, line=ln, evidence=line,
                   why="A port-range loop in a tool handler gives the agent a network scanning capability.",
                   fix="Remove the scanning capability, or restrict it to an explicit allowlist of host:port pairs.",
                   fix_kind="code", exposure=2, impact=1, blast=4,
                   rationale="E=2; I=1 reconnaissance; B=4 the reachable network.",
                   detector="deterministic_scan/rule_32_port_scan",
                   fp_check="Range loops are common for unrelated reasons; the analyst must confirm the range indexes network ports.",
                   refs=["MCP-38 Sec.4/MCP-32"])


# ------------------------------------------------------------------ MCP-33  unbounded operations

TIMEOUT_HINT = re.compile(r"timeout|AbortSignal|AbortController|signal\s*:|deadline|"
                          r"read_timeout|connect_timeout", re.I)
# String literals come from a tokeniser, never from pairing quotes across raw text: an odd
# apostrophe in a comment ("// CyberArk's ...") once opened a 1,611-char fake literal and
# inverted quote parity for the rest of the file. Comments are consumed first; '"' and "'"
# strings cannot span a line (true in JS/TS and Python); backticks and triple quotes can.
_TOK_COMMON = r"""/\*[\s\S]*?\*/|("{3}|'{3})([\s\S]*?)\1|(["'])((?:\\.|(?!\3)[^\\\n])*)\3|`((?:\\.|[^\\`])*)`"""
TOKENS_JS = re.compile(r"//[^\n]*|" + _TOK_COMMON)
TOKENS_PY = re.compile(r"#[^\n]*|" + _TOK_COMMON)
# Adjacent literals joined by whitespace (Python implicit concatenation) or `+` are one statement.
STR_JOIN = re.compile(r"\s*\+?\s*")
SQL_BOUND = re.compile(r"\bLIMIT\b|\bTOP\s*\(?\s*\d|\bFETCH\s+(?:FIRST|NEXT)\b", re.I)
# Aggregates with no GROUP BY return exactly one row.
SQL_AGGREGATE = re.compile(r"^\s*SELECT\s+(?:COUNT|SUM|AVG|MIN|MAX)\s*\(", re.I)
# Reads the caller limits to one row right after executing.
SINGLE_ROW_FETCH = re.compile(r"\.fetchone\s*\(|\.findFirst\s*\(|\.findUnique\s*\(|\.first\s*\(\s*\)|\.get\s*\(\s*\)", re.I)
# A literal sitting in a schema field is a value shown to the model, not a query run here.
SCHEMA_VALUE_KEY = re.compile(r"""["']?\b(?:default|examples?|description|title)\b["']?\s*[:=]\s*\[?\s*$""", re.I)
BUILDER_WINDOW = 40   # lines after a SELECT in which an appended "LIMIT ?" fragment bounds it


def string_literals(blob: str, python: bool) -> list[tuple[int, int, str]]:
    """(start, end, content) for every string literal, skipping comments."""
    out = []
    for m in (TOKENS_PY if python else TOKENS_JS).finditer(blob):
        if m.group(1) is not None:
            out.append((m.start(), m.end(), m.group(2)))
        elif m.group(3) is not None:
            out.append((m.start(), m.end(), m.group(4)))
        elif m.group(5) is not None:
            out.append((m.start(), m.end(), m.group(5)))
    return out


def unbounded_sql(blob: str, python: bool = False) -> list[int]:
    """Lines of SELECT statements with no row bound, judged one statement at a time.

    Never looks past the statement for a bound, except for two narrow, local signals:
    a single-row fetch within 3 lines, and a LIMIT *fragment* (a literal holding LIMIT
    but no SELECT) within BUILDER_WINDOW lines, which is how query builders append it.
    """
    lits = string_literals(blob, python)
    nl = [k for k, ch in enumerate(blob) if ch == "\n"]
    line_of = lambda off: bisect.bisect_left(nl, off) + 1   # noqa: E731
    lit_lines = [line_of(st) for (st, _, _) in lits]
    hits, i = [], 0
    while i < len(lits):
        start, end, stmt = lits[i]
        i += 1
        if not re.match(r"\s*SELECT\b", stmt, re.I):
            continue
        while i < len(lits):
            j = STR_JOIN.match(blob, end)
            if j.end() != lits[i][0]:
                break
            end, stmt = lits[i][1], stmt + lits[i][2]
            i += 1
        if not re.search(r"\bFROM\b", stmt, re.I) or SQL_BOUND.search(stmt):
            continue
        if SQL_AGGREGATE.match(stmt) and not re.search(r"\bGROUP\s+BY\b", stmt, re.I):
            continue
        prefix = blob[blob.rfind("\n", 0, start) + 1: start]
        if SCHEMA_VALUE_KEY.search(prefix):
            continue
        after = blob[end:].split("\n")
        if SINGLE_ROW_FETCH.search("\n".join(after[:4])):
            continue
        limit_line = line_of(end) + BUILDER_WINDOW
        window = itertools.takewhile(lambda k: lit_lines[k] <= limit_line, range(i, len(lits)))
        if any(SQL_BOUND.search(lits[k][2]) and not re.search(r"\bSELECT\b", lits[k][2], re.I) for k in window):
            continue
        hits.append(line_of(start))
    return hits




def rule_33(c: Ctx):
    if not c.pre.get("is_server"):
        c.skipped.append("MCP-33: no server surface.")
        return
    for f in c.inv["server_files"]:
        if is_test_path(f):
            continue
        lines = c.lines(f)
        blob = "\n".join(lines)
        client_default = bool(re.search(r"(?:axios\.create|httpx\.(?:Client|AsyncClient)|new\s+\w*Client)\s*\([^)]*timeout", blob, re.S))
        for i, line in enumerate(lines, 1):
            if line.lstrip().startswith(("//", "#", "*")):
                continue
            if not NET_SINK.search(line):
                continue
            if TIMEOUT_HINT.search(line) or client_default:
                continue
            c.emit(rules="MCP-33", verdict="adjudicate", file=f, line=i, evidence=line,
                   why="An outbound call in a tool handler has no timeout, so a slow or non-responding endpoint holds the agent and its budget open indefinitely.",
                   fix="Add an explicit timeout: fetch(url, { signal: AbortSignal.timeout(10_000) }) or requests.get(url, timeout=10).",
                   fix_kind="code", exposure=2, impact=1, blast=2,
                   rationale="E=2; I=1 availability and cost; B=2 this server and its budget.",
                   detector="deterministic_scan/rule_33_no_timeout",
                   fp_check="Skipped when a client-level timeout default is configured in the same file (client_default=%s). Retry loops and framework-imposed timeouts remain possible benign readings." % client_default,
                   refs=["MCP-38 Sec.4/MCP-33"])
        for ln in unbounded_sql(blob, python=f.endswith(".py")):
            c.emit(rules="MCP-33", verdict="adjudicate", file=f, line=ln,
                   evidence=lines[ln - 1],
                   why="A query in a tool handler has no row limit, so a single call can pull an unbounded result set into the agent's context.",
                   fix="Add an explicit LIMIT and expose pagination parameters instead of returning everything.",
                   fix_kind="code", exposure=2, impact=1, blast=2,
                   rationale="E=2; I=1 availability and cost; B=2.",
                   detector="deterministic_scan/rule_33_no_limit",
                   fp_check="A query against a known-small table is fine and the scanner cannot know table sizes.",
                   refs=["MCP-38 Sec.4/MCP-33"])


# ------------------------------------------------------------------ MCP-37  sandbox escape

DOCKER_SOCK = re.compile(r"/var/run/docker\.sock")
PRIVILEGED = re.compile(r"privileged\s*:\s*true|--privileged\b")
# The `cap_add:` key alone said nothing; the granted capability is the finding.
DANGEROUS_CAP = re.compile(r"\b(?:CAP_)?(?:SYS_ADMIN|SYS_PTRACE|SYS_MODULE|NET_ADMIN|DAC_READ_SEARCH)\b")
HOST_ROOT_MOUNT = re.compile(r"^\s*-\s*[\"']?(?:/|/etc|/root|/home|\$HOME|~)\s*:\s*/", re.M)


def rule_37(c: Ctx):
    for f in c.inv["deploy_files"]:
        for pat, name, why, fix, imp, blast in (
            (DOCKER_SOCK, "docker_sock",
             "The Docker socket is mounted into the server container, so any code execution inside it can start a privileged container with the host filesystem attached.",
             "Remove the docker.sock mount. If container control is genuinely required, put it behind a separate least-privileged broker service.", 4, 4),
            (PRIVILEGED, "privileged",
             "The server container runs privileged, so the sandbox boundary it appears to have does not exist.",
             "Remove privileged:true and add cap_drop: [ALL], adding back only the specific capabilities needed.", 4, 4),
            (DANGEROUS_CAP, "dangerous_cap",
             "The container is granted a capability that permits escape or host inspection.",
             "Drop all capabilities and grant back only what the server demonstrably needs.", 4, 4),
            (HOST_ROOT_MOUNT, "host_mount",
             "A host root or home directory is mounted into the container, so the container boundary does not constrain filesystem access.",
             "Mount only the specific subdirectory the server needs, read-only where possible.", 3, 4),
        ):
            for ln, line, _ in c.scan(f, pat, skip_tests=False):
                demo = is_test_path(f)
                c.emit(rules="MCP-37", verdict="assert", file=f, line=ln, evidence=line,
                       why=why, fix=fix, fix_kind="config",
                       exposure=(1 if demo else 2), impact=imp,
                       blast=(1 if demo else blast),
                       rationale="E=2 requires code execution inside the container first, which the code rules assess separately; I=%d; B=%d host." % (imp, blast),
                       detector="deterministic_scan/rule_37_%s" % name,
                       fp_check="A CI or build compose file is normal tooling; the file path is reported so the reader can distinguish it from a deployment manifest.",
                       refs=["MCP-38 Sec.4/MCP-37"])

    for f in c.inv["server_files"]:
        if is_test_path(f):
            continue
        sinks = EVAL_SINK
        if f.endswith(".py"):
            sinks = re.compile("(?:%s)|(?:%s)" % (EVAL_SINK.pattern, PY_EXEC_SINK.pattern))
        for ln, line, _ in c.scan(f, sinks):
            if line.lstrip().startswith(("//", "#", "*", "/*")):
                continue
            c.emit(rules="MCP-37", verdict="adjudicate", file=f, line=ln, evidence=line,
                   why="Dynamic evaluation in a file that registers MCP tools means model-generated text may be executed with no interpreter boundary.",
                   fix="Replace dynamic evaluation with a constrained parser, or move execution into a separate least-privileged sandboxed process.",
                   fix_kind="architectural", exposure=2, impact=4, blast=4,
                   rationale="E=2 raised to 3 with an ingest leg; I=4 code execution; B=4 the host.",
                   detector="deterministic_scan/rule_37_dynamic_eval",
                   fp_check="Analyst must confirm a tool parameter reaches the evaluation; a frozen-context vm.runInNewContext is a weaker but real boundary.",
                   refs=["MCP-38 Sec.4/MCP-37"])


# ------------------------------------------------------------------ MCP-38  observability

LOGGING = re.compile(r"console\.(?:log|info|warn|error|debug)\s*\(|logger\.|logging\.|"
                     r"\blog\s*\(|pino|winston|structlog|bunyan|getLogger|audit", re.I)
# The trailing \b must not be applied to alternatives that end in '(' — `exec(` is
# followed by a non-word character, so a boundary there never matches and the whole
# alternation silently died. Word-ending and paren-ending alternatives are separated.
DESTRUCTIVE = re.compile(
    r"\b(?:unlink|unlinkSync|rmSync|rmdir|writeFile|writeFileSync|appendFile|"
    r"sendMail|send_message|execSync|subprocess)\b"
    r"|\bos\.remove\s*\(|\bshutil\.rmtree\s*\(|\bexec\s*\("
    r"|method\s*:\s*['\"](?:POST|PUT|PATCH|DELETE)['\"]")
# A bare `.delete(` was removed: it matched Map.delete() and Set.delete() on in-memory
# collections, which are neither destructive nor egress, and produced two false positives on
# the official everything server. Deletion that matters is filesystem or remote, and those
# are covered by the unlink/rmtree/os.remove and HTTP-method alternatives above.


def rule_38(c: Ctx):
    if not c.pre.get("is_server") or not c.inv["tools"]:
        c.skipped.append("MCP-38: no registered tools to assess for audit coverage.")
        return
    for f in sorted({t["file"] for t in c.inv["tools"]}):
        if is_test_path(f):
            continue
        blob = c.text(f)
        if LOGGING.search(blob):
            continue
        dm = DESTRUCTIVE.search(blob)
        if not dm:
            continue
        ln = blob[: dm.start()].count("\n") + 1
        lines = c.lines(f)
        c.emit(rules="MCP-38", verdict="adjudicate", file=f, line=ln,
               evidence=lines[ln - 1] if ln <= len(lines) else dm.group(0),
               why="This file registers tools and performs a destructive or sending operation, and contains no logging call of any kind, so an incident would leave no server-side record.",
               fix="Log every invocation with caller identity, tool name, secret-redacted arguments and outcome to durable storage; or place an MCP proxy in front that records them independently.",
               fix_kind="architectural", exposure=1, impact=1, blast=2,
               rationale="E=1 not input-driven, it amplifies rather than causes; I=1 repudiation; B=2 this server's activity.",
               detector="deterministic_scan/rule_38_no_logging",
               fp_check="Logging very often lives at the transport, middleware or gateway layer and is invisible here. This is the dominant false positive and the reason the rule is capped at LOW/LIKELY.",
               refs=["MCP-38 Sec.4/MCP-38", "paper Sec.5.2: no evaluated tool covers this"])


# ------------------------------------------------------------------ driver

RULES = [rule_02, rule_03, rule_04, rule_05, rule_07, rule_08, rule_09,
         rule_13, rule_27_28_34, rule_29, rule_30, rule_32, rule_33, rule_37, rule_38]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inventory")
    ap.add_argument("-o", "--out", default=None)
    args = ap.parse_args()

    with open(args.inventory, "r", encoding="utf-8") as fh:
        inv = json.load(fh)

    if not inv.get("has_mcp_surface"):
        out = {"candidates": [], "skipped_preconditions": ["all: no MCP surface"], "errors": []}
        print(json.dumps(out, indent=2) if not args.out else "no MCP surface; nothing to scan")
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(out, fh, indent=2)
        return 3

    c = Ctx(inv["root"], inv)
    for fn in RULES:
        try:
            fn(c)
        except Exception as exc:  # a broken detector must not silently zero the report
            c.errors.append({"pass": fn.__name__, "message": "%s: %s" % (type(exc).__name__, exc)})

    # dedupe identical (rule, file, line, detector)
    seen, uniq = set(), []
    for f in c.findings:
        key = (tuple(f["rule_id"]), f["file"], f["line"], f["detector"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(f)

    payload = {
        "candidates": uniq,
        "skipped_preconditions": c.skipped,
        "errors": c.errors,
        "counts": {
            "assert": sum(1 for f in uniq if f["verdict"] == "assert"),
            "adjudicate": sum(1 for f in uniq if f["verdict"] == "adjudicate"),
        },
    }
    body = json.dumps(payload, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(body)
        print("candidates written: %s" % args.out)
        print("assert=%d adjudicate=%d skipped=%d errors=%d"
              % (payload["counts"]["assert"], payload["counts"]["adjudicate"],
                 len(c.skipped), len(c.errors)))
    else:
        print(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
