#!/usr/bin/env python3
"""
SinkHound - an LLM-assisted PHP source auditor.

What it does
  1. PRE-SCAN (no API, free): walks a PHP repo, finds dangerous sinks and
     user-controlled sources with regexes, and ranks files by how promising they are.
  2. AGENT (Claude API, tool use): for each top-ranked file, Claude reads the code,
     greps for helpers/definitions, traces user input to the sink, checks for
     sanitization and auth, and submits structured findings.
  3. EVIDENCE CHECK: every finding is machine-verified before it is accepted.
     The quoted code must really exist in the cited file near the cited line.
     This stops the most common LLM failure (invented code / wrong line numbers).
  4. REPORT: audit_report.md + audit_report.json, sorted by severity/confidence.

Everything it reports is a LEAD, not a confirmed vulnerability. You verify by hand.
It only reads local files. It sends no traffic to any target.

Usage
  pip install anthropic
  export ANTHROPIC_API_KEY=sk-ant-...
  python sinkhound.py /path/to/repo                       # full run
  python sinkhound.py /path/to/repo --dry-run             # pre-scan only, no API cost
  python sinkhound.py /path/to/repo --max-files 15 --out ./results
  python sinkhound.py /path/to/repo --only 'admin/*'      # restrict to a path glob
  python sinkhound.py /path/to/repo --model claude-sonnet-5-5

Only audit code you are authorized to test (your own, open-source for research,
or in-scope for a bounty program).
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_MODEL = os.environ.get("SINKHOUND_MODEL", "claude-sonnet-5-5")

PHP_EXTS = {".php", ".phtml", ".inc", ".php3", ".php4", ".php5", ".php7", ".phps"}
SKIP_DIRS = {".git", ".svn", ".hg", ".idea", ".vscode", "node_modules", "__pycache__"}
VENDOR_DIRS = {"vendor", "third_party", "thirdparty", "libs", "lib_external"}
MAX_FILE_BYTES = 400_000
TOOL_OUTPUT_CAP = 12_000
READ_LINES_CAP = 400

# --------------------------------------------------------------------------- #
# Pre-scan: sources and sinks
# --------------------------------------------------------------------------- #

SOURCES = re.compile(
    r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER|ENV)\b"
    r"|php://input|\bgetallheaders\s*\(|\$HTTP_(?:GET|POST|COOKIE)_VARS"
)

# (vuln_class, weight, regex)
SINK_RULES = [
    ("rce", 10, re.compile(
        r"\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function)\s*\(")),
    ("rce", 10, re.compile(r"`[^`\n]*\$[^`\n]*`")),
    ("rce", 10, re.compile(r"preg_replace\s*\(\s*(['\"])[^'\"]*/[a-zA-Z]*e[a-zA-Z]*\1")),
    ("deserialization", 9, re.compile(r"\b(?:unserialize|maybe_unserialize)\s*\(")),
    ("file_inclusion", 8, re.compile(r"\b(?:include|include_once|require|require_once)\b[^;\n]*\$")),
    ("sqli", 8, re.compile(
        r"\b(?:mysql_query|mysqli_query|mysqli_multi_query|pg_query|sqlite_query|mysql_db_query)\s*\("
        r"|->\s*(?:query|exec|multi_query|real_query|get_results|get_row|get_var)\s*\(")),
    ("file_upload", 7, re.compile(r"\bmove_uploaded_file\s*\(")),
    ("ssrf", 6, re.compile(
        r"\bcurl_init\s*\(|CURLOPT_URL|\bfsockopen\s*\(|\bget_headers\s*\("
        r"|\bfile_get_contents\s*\(\s*\$|\bfile_get_contents\s*\(\s*['\"]https?")),
    ("file_write", 5, re.compile(r"\b(?:file_put_contents|fwrite|fputs)\s*\(")),
    ("path_traversal", 5, re.compile(
        r"\b(?:file_get_contents|readfile|fopen|file|unlink|rename|copy|rmdir|mkdir|highlight_file"
        r"|show_source|fpassthru|readlink|file_exists|is_file|scandir|opendir)\s*\(\s*[^)]*\$")),
    ("xxe", 5, re.compile(
        r"\b(?:simplexml_load_string|simplexml_load_file|DOMDocument|XMLReader|loadXML)\b")),
    ("variable_injection", 5, re.compile(r"\bextract\s*\(|\bparse_str\s*\([^,)]*\)|\$\$\w+")),
    ("dynamic_call", 5, re.compile(
        r"\bcall_user_func(?:_array)?\s*\(|\$\w+\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b|\bnew\s+\$\w+")),
    ("open_redirect", 3, re.compile(r"\bheader\s*\(\s*['\"]\s*Location\s*:", re.I)),
    ("mail_injection", 3, re.compile(r"\bmail\s*\(")),
    ("xss", 2, re.compile(r"\b(?:echo|print)\b[^;\n]*\$|<\?=\s*[^?\n]*\$")),
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}

VULN_CLASSES = [
    "sqli", "rce_command_injection", "code_injection", "file_inclusion", "path_traversal",
    "file_upload", "file_write", "file_read", "deserialization", "xss_reflected", "xss_stored",
    "ssrf", "open_redirect", "xxe", "auth_bypass", "idor", "csrf", "other",
]


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def iter_php_files(root: Path, include_vendor: bool = False):
    skip = set(SKIP_DIRS) | (set() if include_vendor else VENDOR_DIRS)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.is_symlink():  # a symlink could point outside the repo (e.g. at ~/.ssh)
                continue
            if p.suffix.lower() in PHP_EXTS:
                try:
                    if p.stat().st_size <= MAX_FILE_BYTES:
                        yield p
                except OSError:
                    continue


def prescan_file(path: Path, root: Path) -> dict | None:
    text = read_text(path)
    if not text:
        return None
    lines = text.splitlines()
    hits = []
    per_class: dict[str, int] = {}
    for i, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith(("//", "#", "/*", "*")):
            continue
        seen_here = set()
        for cls, weight, rx in SINK_RULES:
            if cls in seen_here:
                continue
            if rx.search(line):
                seen_here.add(cls)
                per_class[cls] = per_class.get(cls, 0) + 1
                hits.append({"line": i, "class": cls, "weight": weight, "code": s[:200]})
    if not hits:
        return None
    has_source = bool(SOURCES.search(text))
    # score: each class counts its first 3 hits, so a file full of `echo` cannot outrank a file with eval
    counted: dict[str, int] = {}
    score = 0
    for h in hits:
        c = counted.get(h["class"], 0)
        if c < 3:
            score += h["weight"]
            counted[h["class"]] = c + 1
    if has_source:
        score += 10
    return {
        "file": path.relative_to(root).as_posix(),
        "score": score,
        "has_direct_source": has_source,
        "hits": hits,
        "lines": len(lines),
    }


def prescan_repo(root: Path, include_vendor: bool, only: str | None) -> list[dict]:
    results = []
    for p in iter_php_files(root, include_vendor):
        rel = p.relative_to(root).as_posix()
        if only and not fnmatch.fnmatch(rel, only):
            continue
        r = prescan_file(p, root)
        if r:
            results.append(r)
    results.sort(key=lambda r: (-r["score"], r["file"]))
    return results


# --------------------------------------------------------------------------- #
# Tool implementations (sandboxed to the repo root)
# --------------------------------------------------------------------------- #

class Repo:
    def __init__(self, root: Path, include_vendor: bool = False):
        self.root = root.resolve()
        self.include_vendor = include_vendor

    def resolve(self, rel: str) -> Path:
        rel = (rel or ".").strip()
        p = (self.root / rel).resolve()
        if p != self.root and not p.is_relative_to(self.root):
            raise ValueError("path escapes the repository root")
        return p

    def rel(self, p: Path) -> str:
        return p.relative_to(self.root).as_posix()

    def _walk(self, base: Path, php_only: bool = True):
        skip = set(SKIP_DIRS) | (set() if self.include_vendor else VENDOR_DIRS)
        if base.is_file():
            yield base
            return
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in skip)
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                if p.is_symlink():  # never read through symlinks; they can point outside the repo
                    continue
                if php_only and p.suffix.lower() not in PHP_EXTS:
                    continue
                yield p

    # ---- tools ----
    def list_files(self, directory: str = ".", pattern: str | None = None) -> str:
        base = self.resolve(directory)
        if not base.exists():
            return f"Error: {directory} does not exist"
        out = []
        for p in self._walk(base):
            rel = self.rel(p)
            if pattern and not fnmatch.fnmatch(rel, pattern):
                continue
            out.append(rel)
            if len(out) >= 200:
                out.append("... (truncated at 200 files; narrow with directory/pattern)")
                break
        return "\n".join(out) if out else "(no matching PHP files)"

    def read_file(self, path: str, start_line: int = 1, end_line: int | None = None) -> str:
        p = self.resolve(path)
        if not p.is_file():
            return f"Error: {path} is not a file"
        lines = read_text(p).splitlines()
        total = len(lines)
        start = max(1, int(start_line or 1))
        end = int(end_line) if end_line else min(total, start + READ_LINES_CAP - 1)
        end = min(end, total, start + READ_LINES_CAP - 1)
        if start > total:
            return f"Error: file has only {total} lines"
        body = "\n".join(f"{i:5d}| {lines[i - 1]}" for i in range(start, end + 1))
        note = ""
        if end < total:
            note = f"\n[showing lines {start}-{end} of {total}; call again with start_line={end + 1} for more]"
        return f"{self.rel(p)} ({total} lines)\n{body}{note}"

    def grep_code(self, pattern: str, path: str = ".", ignore_case: bool = False,
                  max_results: int = 60) -> str:
        try:
            rx = re.compile(pattern, re.I if ignore_case else 0)
        except re.error as e:
            return f"Error: invalid regex: {e}"
        base = self.resolve(path)
        if not base.exists():
            return f"Error: {path} does not exist"
        max_results = max(1, min(int(max_results or 60), 200))
        out = []
        for p in self._walk(base):
            try:
                if p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            for i, line in enumerate(read_text(p).splitlines(), 1):
                if rx.search(line):
                    out.append(f"{self.rel(p)}:{i}: {line.strip()[:200]}")
                    if len(out) >= max_results:
                        out.append(f"... (stopped at {max_results} results; refine the pattern)")
                        return "\n".join(out)
        return "\n".join(out) if out else "(no matches)"

    def find_definition(self, name: str) -> str:
        n = re.escape(name.strip())
        pat = rf"\b(?:function|class|interface|trait)\s+&?{n}\b|\bdefine\s*\(\s*['\"]{n}['\"]"
        return self.grep_code(pat, ".", False, 20)


# --------------------------------------------------------------------------- #
# Finding validation (anti-hallucination)
# --------------------------------------------------------------------------- #

REQUIRED_FIELDS = ["file", "line", "vuln_class", "severity", "confidence", "title",
                   "source", "data_flow", "evidence", "auth_required", "verification_steps"]


def validate_finding(repo: Repo, f: dict) -> tuple[bool, str]:
    for k in REQUIRED_FIELDS:
        if k not in f or f[k] in (None, ""):
            return False, f"missing required field '{k}'"
    if f["vuln_class"] not in VULN_CLASSES:
        return False, f"vuln_class must be one of {VULN_CLASSES}"
    if f["severity"] not in SEVERITY_ORDER:
        return False, "severity must be critical|high|medium|low|info"
    if f["confidence"] not in CONFIDENCE_ORDER:
        return False, "confidence must be high|medium|low"
    try:
        line = int(f["line"])
    except (TypeError, ValueError):
        return False, "line must be an integer"
    try:
        p = repo.resolve(str(f["file"]))
    except ValueError as e:
        return False, str(e)
    if not p.is_file():
        return False, f"file '{f['file']}' does not exist in the repo"
    file_lines = read_text(p).splitlines()
    if not (1 <= line <= len(file_lines)):
        return False, f"line {line} is outside the file (it has {len(file_lines)} lines)"

    ev_lines = [l.strip() for l in str(f["evidence"]).splitlines() if l.strip()]
    # tolerate line-number prefixes copied from read_file output ("  12| code")
    ev_lines = [re.sub(r"^\d+\|\s?", "", l) for l in ev_lines]
    if not ev_lines:
        return False, "evidence is empty"
    stripped = [l.strip() for l in file_lines]
    positions = []
    for ev in ev_lines:
        idxs = [i + 1 for i, fl in enumerate(stripped) if ev in fl]
        if not idxs:
            return False, (f"evidence line not found verbatim in {f['file']}: {ev[:120]!r}. "
                           "Copy code exactly from read_file output.")
        positions.append(idxs)
    nearest = min(abs(i - line) for idxs in positions for i in idxs)
    if nearest > 15:
        return False, ("evidence exists in the file but is more than 15 lines from the reported line; "
                       "fix 'line' to point at the sink")
    return True, "ok"


def finding_key(f: dict) -> tuple:
    return (f["file"], int(f["line"]), f["vuln_class"])


# --------------------------------------------------------------------------- #
# Agent
# --------------------------------------------------------------------------- #

SYSTEM_PROMPT = """You are a senior application-security engineer auditing PHP source code for \
vulnerabilities. The owner of this code (or an authorized bug-bounty/open-source research context) \
has asked for this review. You only read code with your tools; you never need to run anything.

Method for the file you are given:
1. Read the whole file (use read_file in chunks if needed).
2. For each dangerous sink, trace backwards: where does every argument come from? Follow variables, \
function parameters, includes, and class properties. Use grep_code / find_definition to see how \
helper functions and callers behave. Check callers of functions that take user input.
3. Decide if attacker-controlled data (GET/POST/REQUEST/COOKIE/FILES/SERVER headers, php://input, \
or stored data an attacker previously wrote) reaches the sink WITHOUT effective sanitization. \
Effective means: prepared statements with bound params, intval/(int) casts, strict whitelists, \
basename + extension whitelist, realpath prefix checks, htmlspecialchars with the right context, \
escapeshellarg, etc. Note weak or bypassable sanitization (blacklists, addslashes in numeric context, \
str_replace('../','')), and say why it is bypassable.
4. Check reachability: is the file or function reachable by an unauthenticated user? Look for \
session/auth/capability checks (e.g. $_SESSION checks, is_admin(), a global auth include, \
defined('ABSPATH') guards). Record the answer in auth_required.
5. For each real, exploitable issue call report_finding. 'evidence' MUST be copied verbatim from the \
code (the sink line and the lines that show the tainted flow); it is machine-checked and rejected if \
it does not appear in the file near 'line'. 'line' must be the sink line.
6. When finished with this file (including when you find nothing), call finish.

Rules:
- Report only issues with a concrete tainted path you actually traced. No best-practice nitpicks, \
no "might be vulnerable if", no missing-header or version-disclosure findings.
- Confidence: high = traced end to end, no effective sanitization, clearly reachable. \
medium = traced but reachability/auth or one hop is uncertain. low = plausible but unverified.
- Severity reflects realistic impact given auth_required (unauthenticated RCE/SQLi = critical/high; \
admin-only XSS = low).
- The pre-scan hints are regex matches only. Many are false positives. Ignore the ones that are safe.
- Do not invent code, function behavior, or line numbers. If you did not read it, do not claim it.
- Be efficient: avoid re-reading the same ranges. Do not exceed what is needed.
- verification_steps must be concrete manual steps (what request/parameter to send and what result \
confirms it) so the human can confirm quickly."""

TOOLS = [
    {
        "name": "list_files",
        "description": "List PHP files in the repo, optionally under a directory and/or matching a glob pattern.",
        "input_schema": {"type": "object", "properties": {
            "directory": {"type": "string", "description": "Directory relative to repo root. Default '.'"},
            "pattern": {"type": "string", "description": "fnmatch glob on the relative path, e.g. 'includes/*.php'"},
        }},
    },
    {
        "name": "read_file",
        "description": "Read a file with line numbers. Returns up to 400 lines per call.",
        "input_schema": {"type": "object", "properties": {
            "path": {"type": "string"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer"},
        }, "required": ["path"]},
    },
    {
        "name": "grep_code",
        "description": "Regex search across PHP files (Python regex syntax). Returns file:line: text.",
        "input_schema": {"type": "object", "properties": {
            "pattern": {"type": "string"},
            "path": {"type": "string", "description": "File or directory to search. Default '.'"},
            "ignore_case": {"type": "boolean"},
            "max_results": {"type": "integer"},
        }, "required": ["pattern"]},
    },
    {
        "name": "find_definition",
        "description": "Find where a function, class, interface, trait, or constant is defined.",
        "input_schema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]},
    },
    {
        "name": "report_finding",
        "description": "Submit one vulnerability finding. It is machine-validated; fix and resubmit if rejected.",
        "input_schema": {"type": "object", "properties": {
            "file": {"type": "string", "description": "Repo-relative path of the file containing the sink"},
            "line": {"type": "integer", "description": "Line number of the sink"},
            "vuln_class": {"type": "string", "enum": VULN_CLASSES},
            "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
            "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
            "title": {"type": "string", "description": "Short title, e.g. 'Unauthenticated SQLi in id parameter'"},
            "source": {"type": "string", "description": "Where attacker input enters (param/header, file:line)"},
            "data_flow": {"type": "string", "description": "Step-by-step flow from source to sink with file:line refs"},
            "evidence": {"type": "string", "description": "Verbatim code lines proving the flow (sink + key lines)"},
            "sanitization_notes": {"type": "string", "description": "What sanitization exists and why it fails"},
            "auth_required": {"type": "string", "description": "none | user | admin | unknown, with a short reason"},
            "verification_steps": {"type": "string", "description": "Concrete manual steps to confirm"},
        }, "required": REQUIRED_FIELDS},
    },
    {
        "name": "finish",
        "description": "Call when done with the current file. Provide a one or two sentence summary.",
        "input_schema": {"type": "object", "properties": {"summary": {"type": "string"}}, "required": ["summary"]},
    },
]


class Session:
    """Mutable state shared across files."""

    def __init__(self):
        self.findings: list[dict] = []
        self.keys: set = set()
        self.rejections = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.file_summaries: dict[str, str] = {}
        self.file_errors: dict[str, str] = {}


def clip(s: str) -> str:
    if len(s) <= TOOL_OUTPUT_CAP:
        return s
    return s[:TOOL_OUTPUT_CAP] + f"\n[output truncated at {TOOL_OUTPUT_CAP} chars]"


def dispatch(repo: Repo, state: Session, name: str, inp: dict, current_file: str) -> tuple[str, bool, bool]:
    """Returns (output, is_error, finished)."""
    try:
        if name == "list_files":
            return clip(repo.list_files(inp.get("directory", "."), inp.get("pattern"))), False, False
        if name == "read_file":
            return clip(repo.read_file(inp["path"], inp.get("start_line", 1), inp.get("end_line"))), False, False
        if name == "grep_code":
            return clip(repo.grep_code(inp["pattern"], inp.get("path", "."),
                                       bool(inp.get("ignore_case", False)),
                                       inp.get("max_results", 60))), False, False
        if name == "find_definition":
            return clip(repo.find_definition(inp["name"])), False, False
        if name == "report_finding":
            ok, msg = validate_finding(repo, inp)
            if not ok:
                state.rejections += 1
                return f"REJECTED: {msg}", True, False
            key = finding_key(inp)
            if key in state.keys:
                return "Duplicate of an already-recorded finding; skipping.", False, False
            state.keys.add(key)
            rec = {k: inp.get(k, "") for k in REQUIRED_FIELDS + ["sanitization_notes"]}
            rec["line"] = int(rec["line"])
            rec["found_while_auditing"] = current_file
            state.findings.append(rec)
            return f"Recorded finding #{len(state.findings)}.", False, False
        if name == "finish":
            state.file_summaries[current_file] = str(inp.get("summary", ""))[:500]
            return "Done.", False, True
        return f"Error: unknown tool '{name}'", True, False
    except KeyError as e:
        return f"Error: missing argument {e}", True, False
    except Exception as e:  # tool errors go back to the model, they must never crash the run
        return f"Error: {type(e).__name__}: {e}", True, False


def build_user_prompt(file_info: dict) -> str:
    hits = file_info["hits"][:40]
    hit_txt = "\n".join(f"  line {h['line']} [{h['class']}]: {h['code']}" for h in hits)
    more = "" if len(file_info["hits"]) <= 40 else f"\n  ... and {len(file_info['hits']) - 40} more"
    src = "yes" if file_info["has_direct_source"] else "no (input may arrive via includes/functions/classes)"
    return (
        f"Audit this file: {file_info['file']} ({file_info['lines']} lines)\n"
        f"Reads superglobals directly: {src}\n\n"
        f"Regex pre-scan hits (hints only, many are false positives):\n{hit_txt}{more}\n\n"
        "Read the file, trace the interesting sinks, report verified findings with report_finding, "
        "then call finish."
    )


def run_file(client, model: str, repo: Repo, state: Session, file_info: dict,
             max_turns: int, verbose: bool) -> None:
    current = file_info["file"]
    messages = [{"role": "user", "content": build_user_prompt(file_info)}]
    finished = False
    for turn in range(max_turns):
        resp = client.messages.create(
            model=model, max_tokens=4096, system=SYSTEM_PROMPT, tools=TOOLS, messages=messages,
        )
        usage = getattr(resp, "usage", None)
        if usage:
            state.input_tokens += getattr(usage, "input_tokens", 0) or 0
            state.output_tokens += getattr(usage, "output_tokens", 0) or 0
        messages.append({"role": "assistant", "content": resp.content})

        if resp.stop_reason == "max_tokens":
            state.file_errors[current] = "model output hit max_tokens; file may be incompletely audited"
            return
        tool_uses = [b for b in resp.content if getattr(b, "type", "") == "tool_use"]
        if not tool_uses:
            return  # model ended its turn without calling finish; accept
        results = []
        for tu in tool_uses:
            out, is_err, fin = dispatch(repo, state, tu.name, dict(tu.input or {}), current)
            if verbose:
                print(f"      [{turn + 1}] {tu.name} -> {out.splitlines()[0][:100] if out else ''}")
            results.append({"type": "tool_result", "tool_use_id": tu.id, "content": out, "is_error": is_err})
            finished = finished or fin
        if finished:
            return
        messages.append({"role": "user", "content": results})
    state.file_errors[current] = f"hit max turns ({max_turns}) before finishing"


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9),
                                           CONFIDENCE_ORDER.get(f["confidence"], 9), f["file"], f["line"]))


def write_reports(out_dir: Path, repo_root: Path, model: str, state: Session,
                  scanned: list[dict], audited: list[str], dry_run: bool) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    findings = sort_findings(state.findings)
    meta = {
        "repo": str(repo_root), "generated": datetime.now(timezone.utc).isoformat(),
        "model": None if dry_run else model, "dry_run": dry_run,
        "files_with_sinks": len(scanned), "files_audited": len(audited),
        "tokens": {"input": state.input_tokens, "output": state.output_tokens},
        "rejected_submissions": state.rejections,
    }
    (out_dir / "audit_report.json").write_text(json.dumps({
        "meta": meta, "findings": findings, "file_summaries": state.file_summaries,
        "file_errors": state.file_errors,
        "prescan": [{k: v for k, v in s.items() if k != "hits"} | {"hit_count": len(s["hits"])} for s in scanned],
    }, indent=2), encoding="utf-8")

    md = [f"# PHP audit report", "",
          f"- Repo: `{repo_root}`", f"- Generated: {meta['generated']}",
          f"- Model: {meta['model'] or 'n/a (dry run)'}",
          f"- Files with sinks: {len(scanned)} | audited by agent: {len(audited)}",
          f"- Tokens: {state.input_tokens:,} in / {state.output_tokens:,} out",
          f"- Findings rejected by the evidence checker: {state.rejections}", "",
          "> Every item below is a **lead**. The quoted code was machine-verified to exist in the file, "
          "but the exploitability judgment is the model's. Confirm each one manually before reporting it.", ""]
    if dry_run:
        md += ["## Pre-scan ranking (dry run)", "", "| Score | File | Direct source | Hits |", "|---|---|---|---|"]
        for s in scanned[:100]:
            md.append(f"| {s['score']} | `{s['file']}` | {'yes' if s['has_direct_source'] else 'no'} | {len(s['hits'])} |")
    else:
        md += ["## Summary", ""]
        if findings:
            md += ["| # | Severity | Conf. | Class | Location | Auth |", "|---|---|---|---|---|---|"]
            for i, f in enumerate(findings, 1):
                md.append(f"| {i} | {f['severity']} | {f['confidence']} | {f['vuln_class']} | "
                          f"`{f['file']}:{f['line']}` | {str(f['auth_required'])[:40]} |")
        else:
            md.append("No findings were accepted.")
        md.append("")
        for i, f in enumerate(findings, 1):
            md += [f"## {i}. {f['title']}", "",
                   f"- **Severity / confidence:** {f['severity']} / {f['confidence']}",
                   f"- **Class:** {f['vuln_class']}",
                   f"- **Sink:** `{f['file']}:{f['line']}`",
                   f"- **Auth required:** {f['auth_required']}",
                   f"- **Source:** {f['source']}", "",
                   "**Data flow**", "", str(f["data_flow"]), "",
                   "**Evidence (verified present in file)**", "", "```php", str(f["evidence"]).strip(), "```", ""]
            if f.get("sanitization_notes"):
                md += ["**Sanitization notes**", "", str(f["sanitization_notes"]), ""]
            md += ["**How to verify manually**", "", str(f["verification_steps"]), ""]
        if state.file_errors:
            md += ["## Files that were not fully audited", ""]
            md += [f"- `{k}`: {v}" for k, v in state.file_errors.items()]
            md.append("")
    (out_dir / "audit_report.md").write_text("\n".join(md), encoding="utf-8")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="LLM-assisted PHP source auditor (leads, not verdicts).")
    ap.add_argument("repo", help="path to the PHP repository")
    ap.add_argument("--out", default="sinkhound_out", help="output directory (default: sinkhound_out)")
    ap.add_argument("--model", default=DEFAULT_MODEL, help=f"Claude model (default: {DEFAULT_MODEL})")
    ap.add_argument("--max-files", type=int, default=25, help="audit at most N top-ranked files (default 25)")
    ap.add_argument("--max-turns", type=int, default=20, help="max tool-use turns per file (default 20)")
    ap.add_argument("--min-score", type=int, default=8, help="skip files scoring below this (default 8)")
    ap.add_argument("--only", help="restrict to relative paths matching this glob, e.g. 'admin/*'")
    ap.add_argument("--include-vendor", action="store_true", help="also scan vendor/ and similar dirs")
    ap.add_argument("--dry-run", action="store_true", help="pre-scan only; no API calls")
    ap.add_argument("-v", "--verbose", action="store_true", help="print each tool call")
    return ap.parse_args(argv)


def main(argv=None, client=None) -> int:
    args = parse_args(argv)
    root = Path(args.repo).expanduser().resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    print(f"[*] Pre-scanning {root} ...")
    scanned = prescan_repo(root, args.include_vendor, args.only)
    if not scanned:
        print("[!] No PHP files with dangerous sinks found. Nothing to audit.")
        return 0
    targets = [s for s in scanned if s["score"] >= args.min_score][: args.max_files]
    print(f"[*] {len(scanned)} files contain sinks; {len(targets)} selected (score >= {args.min_score}, "
          f"max {args.max_files}).")
    for s in targets[:15]:
        print(f"    {s['score']:4d}  {s['file']}")

    out_dir = Path(args.out)
    state = Session()
    audited: list[str] = []

    if args.dry_run:
        write_reports(out_dir, root, args.model, state, scanned, audited, True)
        print(f"[+] Dry run complete. See {out_dir}/audit_report.md")
        return 0

    if client is None:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            print("error: set ANTHROPIC_API_KEY (or use --dry-run)", file=sys.stderr)
            return 2
        try:
            import anthropic
        except ImportError:
            print("error: pip install anthropic", file=sys.stderr)
            return 2
        client = anthropic.Anthropic(max_retries=5)

    repo = Repo(root, args.include_vendor)
    interrupted = False
    try:
        for n, info in enumerate(targets, 1):
            print(f"[*] ({n}/{len(targets)}) auditing {info['file']} (score {info['score']}) ...")
            before = len(state.findings)
            try:
                run_file(client, args.model, repo, state, info, args.max_turns, args.verbose)
            except KeyboardInterrupt:
                raise
            except Exception as e:  # one bad file/API error must not kill the whole run
                state.file_errors[info["file"]] = f"{type(e).__name__}: {e}"
                print(f"    ! error: {type(e).__name__}: {e}")
                if "authentication" in str(e).lower() or "invalid x-api-key" in str(e).lower():
                    print("    ! API authentication failed; stopping.")
                    break
            audited.append(info["file"])
            print(f"    -> {len(state.findings) - before} new finding(s)")
    except KeyboardInterrupt:
        interrupted = True
        print("\n[!] Interrupted. Writing partial report.")

    write_reports(out_dir, root, args.model, state, scanned, audited, False)
    print(f"[+] {len(state.findings)} finding(s). Tokens: {state.input_tokens:,} in / "
          f"{state.output_tokens:,} out. Report: {out_dir}/audit_report.md")
    return 130 if interrupted else 0


if __name__ == "__main__":
    sys.exit(main())
