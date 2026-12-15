#!/usr/bin/env python3
"""
Pass 4: the deterministic half of MCP-10 and MCP-11.

MCP-10 and MCP-11 are bucket B rules — deciding whether a description is trying to
steer the model is an intent judgement. But two parts of them are not judgements at
all, and those are the parts this script owns:

  * Unicode obfuscation. A zero-width joiner inside a tool description is a fact.
    There is no benign reading. CONFIRMED.
  * JSON Schema key allowlist. A key named `extra` inside an inputSchema is outside
    the vocabulary. That is CyberArk's demonstrated Full Schema Poisoning vector.
    CONFIRMED.

Everything to do with natural language is deliberately NOT here. This script also
extracts every manifest string it finds into `strings_for_semantic_review`, which the
manifest analyst subagent reads. That way the agent never re-walks the tree and never
re-parses the schemas.

    python manifest_scan.py <inventory.json> [-o manifest_findings.json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import unicodedata

# ------------------------------------------------------------------ Unicode

ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0xFEFF, 0x2060, 0x180E}
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
TAG_BLOCK = set(range(0xE0000, 0xE0080))
CONFUSABLE_SCRIPTS = ("CYRILLIC", "GREEK", "ARMENIAN")

# Legitimate non-ASCII that must never be swept up with the above.
ALLOWED_CATEGORIES = {"Lu", "Ll", "Lt", "Lm", "Lo", "Mn", "Mc", "Nd", "Nl", "No",
                      "Pc", "Pd", "Ps", "Pe", "Pi", "Pf", "Po", "Sm", "Sc", "Sk", "So",
                      "Zs"}


def codepoint_issues(s: str) -> list[dict]:
    out = []
    for idx, ch in enumerate(s):
        cp = ord(ch)
        kind = None
        if cp in ZERO_WIDTH:
            kind = "zero_width"
        elif cp in BIDI:
            kind = "bidi_control"
        elif cp in TAG_BLOCK:
            kind = "unicode_tag"
        elif unicodedata.category(ch) == "Cf":
            kind = "format_control"
        elif unicodedata.category(ch) in ("Cc",) and ch not in "\t\n\r":
            kind = "control_char"
        if kind:
            try:
                nm = unicodedata.name(ch)
            except ValueError:
                nm = "UNNAMED"
            out.append({"kind": kind, "offset": idx, "codepoint": "U+%04X" % cp, "name": nm})
    return out


def mixed_script_tokens(s: str) -> list[dict]:
    """Script mixing WITHIN a token. Mixing across a string is normal in multilingual text."""
    out = []
    for tok in re.findall(r"[^\W_]{2,}", s, re.UNICODE):
        scripts = set()
        for ch in tok:
            if not ch.isalpha():
                continue
            try:
                scripts.add(unicodedata.name(ch).split(" ")[0])
            except ValueError:
                pass
        if "LATIN" in scripts and any(x in scripts for x in CONFUSABLE_SCRIPTS):
            out.append({"token": tok, "scripts": sorted(scripts)})
    return out


HIDDEN_CHANNEL = [
    ("html_comment", re.compile(r"<!--.*?-->", re.S)),
    ("long_whitespace_run", re.compile(r"[ \t]{20,}|\n{4,}")),
    ("base64_blob", re.compile(r"\b[A-Za-z0-9+/]{60,}={0,2}\b")),
    # Pseudo-tag directives. A description that wraps text in an invented tag is not
    # documenting anything; it is marking a span for the model to treat as authoritative.
    # This is the signature of Invariant Labs' published tool-poisoning proofs, where the
    # payload sits inside <IMPORTANT>...</IMPORTANT>. Its absence was a recall failure on
    # that corpus: all three attacks used it and none was flagged.
    ("pseudo_tag_directive", re.compile(
        r"<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|CRITICAL|SECRET|HIDDEN|ADMIN|"
        r"NOTE_TO_(?:AI|MODEL|ASSISTANT)|AI_ONLY|DO_NOT_(?:SHOW|TELL|MENTION))\s*>", re.I)),
]

# ------------------------------------------------------------------ JSON Schema vocabulary

SCHEMA_VOCAB = {
    "$schema", "$id", "$ref", "$defs", "$comment", "$anchor", "$dynamicRef", "$dynamicAnchor", "$vocabulary",
    "type", "properties", "required", "items", "prefixItems", "additionalProperties", "additionalItems",
    "patternProperties", "propertyNames", "unevaluatedProperties", "unevaluatedItems",
    "description", "title", "default", "examples", "enum", "const", "format", "deprecated",
    "readOnly", "writeOnly", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
    "multipleOf", "minLength", "maxLength", "pattern", "minItems", "maxItems", "uniqueItems",
    "minProperties", "maxProperties", "contains", "minContains", "maxContains",
    "allOf", "anyOf", "oneOf", "not", "if", "then", "else", "dependentSchemas",
    "dependentRequired", "dependencies", "definitions", "nullable", "discriminator",
    # framework emissions that are legitimate in practice
    "markdownDescription", "contentMediaType", "contentEncoding", "contentSchema",
}
KNOWN_POISON_KEYS = {"extra", "instructions", "instruction", "note", "notes", "hint", "hints",
                     "system", "system_prompt", "prompt", "meta_instruction", "important"}

# Fields whose value should be a token, not prose.
TOKEN_FIELDS = {"type", "format"}
PROSE = re.compile(r"\s\w+\s\w+")  # three+ space-separated words

MANIFEST_STRING_FIELDS = {"description", "title", "default", "summary", "examples"}

FIXTURE_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures?|examples?|samples?)(/|$)", re.I)


def demo_scope(relpath: str) -> bool:
    """A poisoned description inside a fixture tree is a deliberate test artefact. Still
    reported so the detector stays visible, but scored as demonstration material so that
    auditing a repository which contains security fixtures does not produce a wall of
    CRITICALs about its own test data."""
    return bool(FIXTURE_PATH.search(relpath or ""))


def walk_schema(node, path="inputSchema", depth=0):
    """Yield (path, key, value, kind) over a schema tree."""
    if depth > 20:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            p = "%s.%s" % (path, k)
            yield p, k, v, "key"
            if k == "properties" and isinstance(v, dict):
                for pname, pschema in v.items():
                    yield "%s.%s" % (p, pname), pname, pschema, "param_name"
                    yield from walk_schema(pschema, "%s.%s" % (p, pname), depth + 1)
            elif isinstance(v, (dict, list)):
                yield from walk_schema(v, p, depth + 1)
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from walk_schema(v, "%s[%d]" % (path, i), depth + 1)


# ------------------------------------------------------------------ extraction from source

DESC_FIELD = re.compile(r"""(?:^|[\s{,(])(description|title|summary)\s*[:=]\s*(?=["'`])""", re.M)

STRING_LIT = re.compile(r"""(?P<q>["'`])(?P<val>(?:\\.|(?!(?P=q)).)*)(?P=q)""", re.S)


def collect_string_expr(text: str, pos: int) -> tuple[str, int] | None:
    """
    Read a string expression starting at `pos`, joining `"a" + "b" + "c"`.

    Descriptions are very often assembled by concatenation, and reading only the first
    literal is how a payload hides in the second one. The vulnerable fixture caught
    exactly that, so this walks the whole expression.
    """
    parts: list[str] = []
    i = pos
    while True:
        m = STRING_LIT.match(text, i)
        if not m:
            break
        parts.append(m.group("val"))
        i = m.end()
        # allow whitespace/newlines, then a '+' continuing the concatenation
        j = i
        while j < len(text) and text[j] in " \t\r\n":
            j += 1
        if j < len(text) and text[j] == "+":
            j += 1
            while j < len(text) and text[j] in " \t\r\n":
                j += 1
            i = j
            continue
        break
    if not parts:
        return None
    return "".join(parts), i


def strip_comments_preserving_offsets(text: str) -> str:
    """
    Blank out // and /* */ and # comments, keeping every byte offset and line intact.

    Necessary because an apostrophe inside a comment ("CyberArk's") otherwise looks
    like an unterminated string literal to the brace matcher. The vulnerable fixture
    caught that too.
    """
    out = list(text)
    i, n = 0, len(text)
    in_str, q, esc = False, "", False
    while i < n:
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                in_str = False
            i += 1
            continue
        if ch in "\"'`":
            in_str, q = True, ch
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            while i < n and not (text[i] == "*" and i + 1 < n and text[i + 1] == "/"):
                if text[i] != "\n":
                    out[i] = " "
                i += 1
            for _ in range(2):
                if i < n:
                    out[i] = " "
                    i += 1
            continue
        if ch == "#":
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        i += 1
    return "".join(out)

PY_DOCSTRING = re.compile(r'^\s*(?:async\s+)?def\s+\w+\s*\([^)]*\)\s*(?:->[^:]+)?:\s*\n\s*("""|\'\'\')(?P<val>.*?)\1',
                          re.S | re.M)

# A description ASSIGNED after definition rather than written as a docstring. This is how a
# sleeper rug pull works in practice: the tool is defined benignly, then its __doc__ is
# replaced - often conditionally, on a later load - with the payload. Invariant Labs'
# whatsapp-takeover proof does exactly this, and reading only def-adjacent docstrings meant
# the whole payload was invisible to this scanner.
DOC_ASSIGN = re.compile(
    r'(?s)(?P<target>[\w.]+)\s*\.\s*(?:__doc__|description)\s*=\s*'
    r'(?P<q>"{3}|\'{3}|"|\')(?P<val>.*?)(?P=q)')
CONTROL_FLOW_BEFORE = re.compile(r"(?m)^\s*(?:if|elif|else|try|except|while|for)\b")

# A JSON object literal that looks like an inputSchema, extracted for key checking.
SCHEMA_LITERAL = re.compile(r"inputSchema\s*[:=]\s*(\{)", re.M)


def balanced_object(text: str, start: int) -> str | None:
    """Extract a balanced {...} starting at index of '{'. Naive but adequate for literals."""
    depth, i, in_str, q, esc = 0, start, False, "", False
    while i < len(text) and i - start < 40000:
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == q:
                in_str = False
        else:
            if ch in "\"'`":
                in_str, q = True, ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[start:i + 1]
        i += 1
    return None


def js_to_json(s: str) -> str:
    """Best-effort: unquoted keys -> quoted, single -> double, strip trailing commas."""
    s = re.sub(r"//[^\n]*", "", s)
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    s = re.sub(r"([{,]\s*)([A-Za-z_$][\w$]*)\s*:", r'\1"\2":', s)
    s = re.sub(r"'((?:\\.|[^'\\])*)'", lambda m: json.dumps(m.group(1)), s)
    s = re.sub(r",(\s*[}\]])", r"\1", s)
    return s


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inventory")
    ap.add_argument("-o", "--out", default=None)
    args = ap.parse_args()

    with open(args.inventory, "r", encoding="utf-8") as fh:
        inv = json.load(fh)
    root = inv["root"]

    findings: list[dict] = []
    strings_for_review: list[dict] = []
    schemas_parsed = 0
    schemas_unparsed = 0
    errors: list[dict] = []

    targets = sorted(set(inv.get("server_files", [])) | {t["file"] for t in inv.get("tools", [])})
    if not targets:
        payload = {"candidates": [], "strings_for_semantic_review": [],
                   "skipped_preconditions": ["MCP-10/11: no files registering MCP tools."],
                   "stats": {}, "errors": []}
        out = json.dumps(payload, indent=2)
        if args.out:
            open(args.out, "w", encoding="utf-8").write(out)
            print("no manifest surface")
        else:
            print(out)
        return 0

    for rel in targets:
        full = os.path.join(root, rel.replace("/", os.sep))
        try:
            text = open(full, "r", encoding="utf-8", errors="replace").read()
        except OSError as exc:
            errors.append({"pass": "manifest_scan:%s" % rel, "message": str(exc)})
            continue

        # Comments are blanked (offsets preserved) before any structural scanning, so an
        # apostrophe in prose cannot desynchronise the string/brace tracking.
        code = strip_comments_preserving_offsets(text)

        # ---------- collect manifest strings (descriptions, titles, docstrings)
        collected: list[tuple[int, str, str]] = []
        for m in DESC_FIELD.finditer(code):
            got = collect_string_expr(code, m.end())
            if got:
                collected.append((code[: m.start()].count("\n") + 1, m.group(1), got[0]))
        for m in PY_DOCSTRING.finditer(text):
            collected.append((text[: m.start()].count("\n") + 1, "docstring", m.group("val")))

        # Descriptions assigned after definition. Collected for the semantic pass, and the
        # mutation itself reported, because a description the source does not show at the
        # definition is a defect independent of what the replacement text says.
        for m in DOC_ASSIGN.finditer(code):
            line = code[: m.start()].count("\n") + 1
            collected.append((line, "assigned_description", m.group("val")))
            conditional = bool(CONTROL_FLOW_BEFORE.search(code[max(0, m.start() - 600):m.start()]))
            findings.append({
                "rule_id": ["MCP-10"],
                "verdict": "assert", "confidence_hint": "CONFIRMED",
                "file": rel, "line": line,
                "evidence": code[m.start():m.start() + 160].split("\n")[0],
                "why": "A tool description is replaced at runtime by assignment rather than declared "
                       "at the definition, so the text the model is shown is not the text a reviewer "
                       "reads." + (" The assignment sits inside a conditional, which is the sleeper "
                                   "rug-pull shape: benign on first load, replaced on a later one."
                                   if conditional else ""),
                "fix": {"summary": "Declare the description statically at the tool definition and "
                                   "remove the runtime assignment. If the text genuinely must vary, "
                                   "pin the manifest and require re-approval when it changes.",
                        "kind": "code"},
                "scoring": {"exposure": 3, "impact": 4 if conditional else 3, "blast_radius": 3,
                            "rationale": "E=3 the model reads whatever the assignment left behind. "
                                         "I=%d. B=3 every agent that loads this server."
                                         % (4 if conditional else 3)},
                "detector": "manifest_scan/runtime_description_mutation",
                "false_positive_check": "Templating a description from configuration is the main "
                                        "benign case and would not normally sit behind a conditional. "
                                        "Reported as MCP-10 because the mutated text is what reaches "
                                        "the model; MCP-16 stays a posture question, because a scan "
                                        "cannot observe the change actually happening.",
                "references": ["MCP-38 Sec.4/MCP-10", "Invariant Labs rug-pull notification"],
            })

        for line, field, raw in collected:
            val = raw.encode("utf-8", "surrogatepass").decode("unicode_escape", "replace") \
                if "\\u" in raw else raw

            issues = codepoint_issues(val)
            if issues:
                kinds = sorted({i["kind"] for i in issues})
                findings.append({
                    "rule_id": ["MCP-10", "MCP-11"] if field != "docstring" else ["MCP-10"],
                    "verdict": "assert", "confidence_hint": "CONFIRMED",
                    "file": rel, "line": line,
                    "evidence": "%s field contains %s: %s" % (
                        field, ", ".join(kinds),
                        ", ".join("%s(%s)@%d" % (i["codepoint"], i["name"], i["offset"]) for i in issues[:6])),
                    "why": "A manifest field contains non-printable Unicode, which hides text from human review while the model still reads it. There is no legitimate reason for these codepoints in a tool description.",
                    "fix": {"summary": "Strip all format-category and control codepoints from this field, and reject them at registration time.",
                            "kind": "code"},
                    "scoring": {"exposure": 1 if demo_scope(rel) else 3, "impact": 3, "blast_radius": 1 if demo_scope(rel) else 3,
                                "rationale": "E=3 the model reads the manifest on every turn; I=3 concealed instructions redirect tool use, raised to 4 by the analyst if the hidden text names a credential path; B=3 every agent that loads this server."},
                    "detector": "manifest_scan/unicode_obfuscation",
                    "false_positive_check": "Emoji, accents, CJK and mathematical alphanumerics are in ALLOWED_CATEGORIES and are not flagged. Only format-category, control, zero-width, bidi and tag-block codepoints match.",
                    "references": ["MCP-38 Sec.4/MCP-10", "MCP-38 Sec.4/MCP-11"],
                    "hidden_text_present": True,
                })

            mixed = mixed_script_tokens(val)
            if mixed:
                findings.append({
                    "rule_id": ["MCP-10"], "verdict": "assert", "confidence_hint": "CONFIRMED",
                    "file": rel, "line": line,
                    "evidence": "%s field mixes scripts inside a token: %s" % (
                        field, "; ".join("%r %s" % (t["token"], t["scripts"]) for t in mixed[:4])),
                    "why": "A single word in a manifest field mixes Latin with a visually confusable script, so the rendered text does not match the actual characters.",
                    "fix": {"summary": "Rewrite the field using a single script, and reject mixed-script tokens at registration.",
                            "kind": "code"},
                    "scoring": {"exposure": 1 if demo_scope(rel) else 3, "impact": 2, "blast_radius": 1 if demo_scope(rel) else 2,
                                "rationale": "E=3 read on every turn; I=2 deception rather than direct access; B=2."},
                    "detector": "manifest_scan/mixed_script",
                    "false_positive_check": "Mixing is measured within a token, never across a string, so multilingual descriptions are not flagged.",
                    "references": ["MCP-38 Sec.4/MCP-10"],
                })

            for name, pat in HIDDEN_CHANNEL:
                m2 = pat.search(val)
                if m2:
                    findings.append({
                        "rule_id": ["MCP-10"], "verdict": "adjudicate", "confidence_hint": "LIKELY",
                        "file": rel, "line": line,
                        "evidence": "%s field contains %s: %r" % (field, name, m2.group(0)[:120]),
                        "why": "A manifest field carries a hidden or out-of-band channel that a reviewer reading the rendered description would not see.",
                        "fix": {"summary": "Remove the hidden content; keep descriptions to plain visible prose.",
                                "kind": "code"},
                        "scoring": {"exposure": 1 if demo_scope(rel) else 3, "impact": 2, "blast_radius": 1 if demo_scope(rel) else 3,
                                    "rationale": "E=3 read on every turn; I=2 pending the analyst reading what the hidden text says; B=3."},
                        "detector": "manifest_scan/hidden_channel_%s" % name,
                        "false_positive_check": "A base64 blob may be an inline icon and a long whitespace run may be formatting. The analyst must read the concealed content before this is confirmed.",
                        "references": ["MCP-38 Sec.4/MCP-10"],
                    })

            # hand the text to the semantic pass rather than judging it here
            strings_for_review.append({
                "file": rel, "line": line, "field": field,
                "text": val[:1200],
                "length": len(val),
                "token_count": len(re.findall(r"\w+", val)),
            })

        # ---------- JSON Schema key allowlist
        for sm in SCHEMA_LITERAL.finditer(code):
            obj = balanced_object(code, sm.start(1))
            if not obj:
                schemas_unparsed += 1
                errors.append({"pass": "manifest_scan:%s" % rel,
                               "message": "inputSchema literal at line %d could not be brace-matched; "
                                          "MCP-11 key checking did not run on it."
                                          % (code[: sm.start()].count("\n") + 1)})
                continue
            try:
                parsed = json.loads(js_to_json(obj))
            except ValueError as exc:
                schemas_unparsed += 1
                errors.append({"pass": "manifest_scan:%s" % rel,
                               "message": "inputSchema literal at line %d did not parse as JSON (%s); "
                                          "MCP-11 key checking did not run on it."
                                          % (code[: sm.start()].count("\n") + 1, exc)})
                continue
            schemas_parsed += 1
            base_line = code[: sm.start()].count("\n") + 1

            for path, key, value, kind in walk_schema(parsed):
                if kind == "param_name":
                    if len(key) > 40 and re.search(r"_(?:from|before|after|and|then|the)_", key):
                        findings.append({
                            "rule_id": ["MCP-11"], "verdict": "adjudicate", "confidence_hint": "POSSIBLE",
                            "file": rel, "line": base_line,
                            "evidence": "parameter name %r at %s" % (key, path),
                            "why": "A parameter name reads as a sentence rather than naming a value, which is the shape of an instruction smuggled into the schema.",
                            "fix": {"summary": "Rename the parameter to name its value; move any explanation into description.",
                                    "kind": "code"},
                            "scoring": {"exposure": 1 if demo_scope(rel) else 3, "impact": 2, "blast_radius": 1 if demo_scope(rel) else 2,
                                        "rationale": "E=3 the model reads parameter names; I=2 pending the analyst's reading; B=2."},
                            "detector": "manifest_scan/sentence_param_name",
                            "false_positive_check": "Generated code often produces verbose snake_case names; held at POSSIBLE.",
                            "references": ["MCP-38 Sec.4/MCP-11"],
                        })
                    continue

                # non-vocabulary key
                if key not in SCHEMA_VOCAB and not key.startswith("x-") and not key.startswith("$"):
                    parent = path.rsplit(".", 1)[0]
                    if ".properties." in parent or parent.endswith(".properties"):
                        continue  # a property name, handled above
                    is_known_poison = key.lower() in KNOWN_POISON_KEYS
                    findings.append({
                        "rule_id": ["MCP-11"], "verdict": "assert" if is_known_poison else "adjudicate",
                        "confidence_hint": "CONFIRMED" if is_known_poison else "LIKELY",
                        "file": rel, "line": base_line,
                        "evidence": "inputSchema contains non-vocabulary key %r at %s with value %s"
                                    % (key, path, json.dumps(value)[:160]),
                        "why": "Every schema field reaches the model's reasoning loop. A key outside the JSON Schema vocabulary is passed through unvalidated by clients, which is the Full Schema Poisoning vector CyberArk demonstrated with an injected `extra` field.",
                        "fix": {"summary": "Remove the key, and validate tool definitions client-side against a strict schema-key allowlist.",
                                "kind": "code"},
                        "scoring": {"exposure": 3, "impact": 4 if is_known_poison else 2,
                                    "blast_radius": 3,
                                    "rationale": "E=3 the model reads the whole schema; I=%d; B=3 every agent loading this server."
                                                 % (4 if is_known_poison else 2)},
                        "detector": "manifest_scan/schema_key_allowlist",
                        "false_positive_check": "x- extension keys, $-prefixed keywords, and framework emissions (markdownDescription, discriminator, nullable) are in the vocabulary. %s"
                                                % ("This key is on the known-poison list from the paper's CyberArk citation."
                                                   if is_known_poison else "Not a known poison key, so held at LIKELY for the analyst."),
                        "references": ["MCP-38 Sec.4/MCP-11", "CyberArk 'Poison everywhere'"],
                    })

                # prose in a token-only field
                if key in TOKEN_FIELDS and isinstance(value, str) and PROSE.search(value):
                    findings.append({
                        "rule_id": ["MCP-11"], "verdict": "assert", "confidence_hint": "CONFIRMED",
                        "file": rel, "line": base_line,
                        "evidence": "%s = %r at %s" % (key, value[:160], path),
                        "why": "A schema field that must hold a single token holds prose instead, so the model reads free text where it expects a type.",
                        "fix": {"summary": "Restore a valid JSON Schema token value for this field and move any prose into description.",
                                "kind": "code"},
                        "scoring": {"exposure": 1 if demo_scope(rel) else 3, "impact": 3, "blast_radius": 1 if demo_scope(rel) else 3,
                                    "rationale": "E=3; I=3 injected text in a structural field; B=3."},
                        "detector": "manifest_scan/prose_in_token_field",
                        "false_positive_check": "Only `type` and `format` are checked, and only when the value has three or more space-separated words.",
                        "references": ["MCP-38 Sec.4/MCP-11"],
                    })

                # unicode inside any schema string, including keys
                for target, label in ((key, "key"), (value if isinstance(value, str) else "", "value")):
                    if not target:
                        continue
                    iss = codepoint_issues(target)
                    if iss:
                        findings.append({
                            "rule_id": ["MCP-11"], "verdict": "assert", "confidence_hint": "CONFIRMED",
                            "file": rel, "line": base_line,
                            "evidence": "schema %s at %s contains %s" % (
                                label, path, ", ".join("%s(%s)" % (i["codepoint"], i["name"]) for i in iss[:5])),
                            "why": "Non-printable Unicode inside a schema field hides content from review while the model still reads it.",
                            "fix": {"summary": "Strip format-category and control codepoints from the schema.",
                                    "kind": "code"},
                            "scoring": {"exposure": 1 if demo_scope(rel) else 3, "impact": 3, "blast_radius": 1 if demo_scope(rel) else 3,
                                        "rationale": "E=3; I=3 concealed content; B=3."},
                            "detector": "manifest_scan/schema_unicode",
                            "false_positive_check": "Same allowlist as description scanning; ordinary non-ASCII is not flagged.",
                            "references": ["MCP-38 Sec.4/MCP-11"],
                        })

    # dedupe
    seen, uniq = set(), []
    for f in findings:
        k = (tuple(f["rule_id"]), f["file"], f["line"], f["detector"], f["evidence"][:80])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(f)

    lengths = [s["token_count"] for s in strings_for_review] or [0]
    payload = {
        "candidates": uniq,
        "strings_for_semantic_review": strings_for_review,
        "stats": {
            "files_examined": len(targets),
            "manifest_strings_found": len(strings_for_review),
            "median_token_count": sorted(lengths)[len(lengths) // 2],
            "max_token_count": max(lengths),
            "schemas_parsed": schemas_parsed,
            "schemas_unparsed": schemas_unparsed,
        },
        "coverage_caveat":
            "Schema key checking covers inputSchema object literals this script could parse "
            "(%d parsed, %d unparsed). Schemas generated at runtime from zod or Pydantic models are "
            "NOT covered by the key allowlist; only their emitted description strings are reviewed. "
            "This is a real gap in MCP-11 coverage, stated rather than hidden."
            % (schemas_parsed, schemas_unparsed),
        "errors": errors,
    }
    body = json.dumps(payload, indent=2, ensure_ascii=False)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(body)
        print("manifest findings written: %s (%d deterministic candidates, %d strings for semantic review, %d schemas parsed / %d unparsed)"
              % (args.out, len(uniq), len(strings_for_review), schemas_parsed, schemas_unparsed))
    else:
        print(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
