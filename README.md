# SinkHound

An LLM-assisted source-code auditor for PHP applications. It finds dangerous sinks, lets Claude trace
user input to them using code-reading tools, and **machine-verifies every finding's evidence** before it
reaches the report.

It is built for bug-bounty and CVE research on open-source PHP apps: it narrows a large codebase down to a
short, ranked list of leads that you then confirm by hand.

> **Everything SinkHound reports is a lead, not a confirmed vulnerability.** The evidence checker proves the
> quoted code exists in the file. It cannot prove the bug is exploitable. Always verify manually before
> you report anything.

---

## How it works

```
 PHP repo
    |
    v
 1. PRE-SCAN (regex, free, no API)
    - walks all .php/.inc/.phtml files (skips vendor/, .git/, node_modules/)
    - finds sinks: eval/system/exec, include/require with variables, SQL query calls,
      unserialize, move_uploaded_file, file read/write, curl/SSRF, XXE, extract(), echo of variables...
    - detects sources: $_GET, $_POST, $_REQUEST, $_COOKIE, $_FILES, $_SERVER, php://input
    - scores each file; files with RCE/SQLi/deserialization sinks and direct user input rank highest
    |
    v
 2. AGENT (Claude API, tool use) - one session per top-ranked file
    tools: read_file, grep_code, find_definition, list_files, report_finding, finish
    - reads the file, follows variables, includes and helper functions
    - checks sanitization (casts, prepared statements, whitelists, escaping) and whether it is bypassable
    - checks reachability / authentication
    - submits findings as structured JSON
    |
    v
 3. EVIDENCE CHECK (code, not LLM)
    - cited file must exist inside the repo
    - cited line must exist
    - every quoted evidence line must appear verbatim in the file within 15 lines of the cited sink
    - rejected findings are sent back to the model with the reason so it can fix or drop them
    - duplicates are removed
    |
    v
 4. REPORT: audit_report.md + audit_report.json (sorted by severity, then confidence)
```

### Why the evidence check matters

The most common LLM failure in code auditing is inventing code or line numbers. SinkHound rejects any
finding whose quoted code is not really in the file, so what reaches your report at least points at real
lines.

### Safety properties

- **Read-only.** The agent can only read files. It cannot execute code or send network traffic to a target.
- **Sandboxed.** Path traversal (`../`, absolute paths) outside the repo root is blocked.
- **Bounded.** Tool output is size-capped, each file has a turn limit, and the number of files is capped.
- **Fault tolerant.** A tool error or a failure on one file does not kill the run, and Ctrl+C writes a
  partial report.

---

## Requirements

- Python 3.9+
- An Anthropic API key (only needed for the agent stage, not for `--dry-run`)

## Install

```bash
git clone https://github.com/Xmyronn/SinkHound.git
cd SinkHound
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export ANTHROPIC_API_KEY=sk-ant-...
```

## Usage

```bash
# 1. Free pre-scan: see which files rank highest, no API calls
python sinkhound.py /path/to/repo --dry-run

# 2. Small first run, with live tool-call output
python sinkhound.py /path/to/repo --max-files 5 -v

# 3. Full run
python sinkhound.py /path/to/repo --max-files 25 --out ./results

# Only one part of the app
python sinkhound.py /path/to/repo --only 'admin/*'
```

### Options

| Option | Default | Meaning |
|---|---|---|
| `repo` | required | Path to the PHP repository |
| `--out DIR` | `sinkhound_out` | Output directory |
| `--model NAME` | `claude-sonnet-5-5` | Claude model. Also settable with `SINKHOUND_MODEL` |
| `--max-files N` | `25` | Audit at most N top-ranked files |
| `--max-turns N` | `20` | Max tool-use turns per file |
| `--min-score N` | `8` | Skip files whose pre-scan score is below N |
| `--only GLOB` | none | Restrict to relative paths matching a glob, e.g. `includes/*` |
| `--include-vendor` | off | Also scan `vendor/` and similar directories |
| `--dry-run` | off | Pre-scan only, no API calls |
| `-v`, `--verbose` | off | Print each tool call the agent makes |

### Output

- `audit_report.md`: human-readable. A summary table, then per finding: severity, confidence, class,
  `file:line`, whether auth is required, source, data flow, verified evidence, sanitization notes, and
  concrete manual verification steps.
- `audit_report.json`: the same data, machine-readable, plus per-file summaries, files that were not fully
  audited, token counts, and the number of findings the evidence checker rejected.

## Recommended workflow

1. Run `--dry-run` and sanity-check the ranking.
2. Run on a **known-vulnerable** target first (an app and version with a CVE you already understand). If
   SinkHound cannot rediscover a bug you already know about, tune before trusting it on new targets.
3. Run on the real target with a low `--max-files`, then raise it.
4. Open `audit_report.md`. For each finding, reproduce it manually in a local lab install of the app.
5. Only report what you reproduced yourself.

## Example: header-controlled SQL injection

A pattern SinkHound is designed to catch (shopping-cart style code where the client IP is trusted):

```php
$ip = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? $_SERVER['HTTP_X_FORWARDED_FOR'] : $_SERVER['REMOTE_ADDR'];
$data = "where c.client_ip = '".$ip."' ";
$get = $conn->query("SELECT * FROM cart c ".$data);
```

The pre-scan flags the `->query(` sink in a file that reads `$_SERVER`. The agent then traces `$ip` into
`$data` into the query, notes there is no cast or prepared statement, and notes that the code path runs for
unauthenticated visitors. The finding comes back with the source (`X-Forwarded-For` header), the flow, the
verified code, and a manual test to run.

## Tests

The tests run offline with a scripted fake model, so no API key is needed:

```bash
python tests/test_sinkhound.py
# or: pytest
```

They cover: the pre-scanner and its ranking, vendor skipping, the `--only` filter, path-escape blocking,
every tool, the evidence checker (accepts real evidence, rejects invented code, wrong lines, bad paths and
bad enums), and the full agent loop, including a rejected finding, a duplicate, an unknown tool name and
report generation.

What the tests do **not** cover is real model behavior (detection rate and false-positive rate). Measure
that yourself on known-vulnerable apps.

## Limitations

- **Leads, not verdicts.** Exploitability judgment comes from the model and can be wrong, both false
  positives and false negatives.
- **Per-file sessions.** Second-order bugs (stored XSS, second-order SQLi) that span write and read paths in
  different files are hard to catch.
- **Plain-PHP bias.** The regex pre-scan works best on classic procedural/MVC-lite PHP. Heavily
  framework-routed code (Laravel, Symfony) hides input behind abstractions, so the pre-scan misses more.
- **Pre-scan gaps.** A sink that is not in the regex list will not be prioritized, though the agent can
  still find it if it reads that file.
- **Cost.** Each audited file is a multi-turn API session. Start with a small `--max-files`.

## Security notes

- **Your code leaves your machine.** In the agent stage, the files the agent reads are sent to the
  Anthropic API. Do not audit code you are not allowed to share with a third-party service (client or NDA
  code). `--dry-run` sends nothing.
- **Treat the target repo as untrusted input.** Comments or strings inside a repo can try to steer the model
  (prompt injection). The damage is limited: the agent is read-only, cannot run commands, and every
  finding's evidence is checked in code. The worst case is a misleading finding, so keep verifying by hand.
- **Symlinks are never followed** and paths cannot escape the repo root, so a hostile repo cannot make the
  tool read files such as `~/.ssh/id_rsa`.
- **API key.** It is read from the `ANTHROPIC_API_KEY` environment variable only and is never written to
  disk or to reports. Do not commit `.env` files (they are in `.gitignore`).
- **Reports contain code and local paths.** `audit_report.*` includes snippets of the audited code and your
  local repo path. Do not publish them for programs that forbid disclosure.

## Responsible use

Only audit code you are authorized to test: your own, open-source projects for research, or assets in scope
for a bug-bounty program. SinkHound reads local files only, but what you do with the findings is on you.
Follow coordinated disclosure, and do not run exploits against systems you do not own or have permission to
test.

## Project layout

```
sinkhound.py              the whole tool (pre-scan, tools, agent loop, validator, reports)
tests/test_sinkhound.py   offline tests
requirements.txt
```

## Ideas for next steps

- A PoC-validation stage that spins up the app in Docker and tries to confirm each finding
- Cross-file taint tracking and a call graph, to improve second-order bug detection
- SARIF output for CI and editor integration
- Framework-aware route and entry-point discovery

## License

No license has been chosen yet. Add one (for example MIT) before sharing the project publicly.
