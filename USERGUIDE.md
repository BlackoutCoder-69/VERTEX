# VERTEX — Full User Guide

**VERTEX — Vulnerability Evaluation, Risk Testing & Exploitation Framework**

Version 1.1.0 · CLI web VAPT + source-code audit orchestrator

---

## Table of contents

1. [What VERTEX is](#1-what-vertex-is)
2. [How it works](#2-how-it-works)
3. [Installation](#3-installation)
4. [First run](#4-first-run)
5. [Scan types](#5-scan-types)
6. [Web scan stages](#6-web-scan-stages)
7. [Code audit stages](#7-code-audit-stages)
8. [Authenticated scans (email + password)](#8-authenticated-scans)
9. [Running the scan (command examples)](#9-running-the-scan)
10. [Output and reports](#10-output-and-reports)
11. [Options reference](#11-options-reference)
12. [Environment variables](#12-environment-variables)
13. [Exit codes](#13-exit-codes)
14. [Troubleshooting / FAQ](#14-troubleshooting--faq)
15. [Legal notice](#15-legal-notice)

---

## 1. What VERTEX is

VERTEX is a single-file Python command line tool that orchestrates a full
security assessment against an **authorized** target. It does two jobs:

- **Dynamic web VAPT** — recon, port scanning, fingerprinting, vulnerability
  and misconfiguration detection, TLS review, and (in deep mode) content
  discovery plus XSS / SQL-injection testing.
- **Static source-code audit** — dependency vulnerabilities, leaked secrets,
  static analysis, Python/JavaScript security checks and a built-in regex
  pattern scan.

Instead of memorising a dozen tools and stitching their outputs together,
you point VERTEX at a URL or a source directory and it runs the pipeline,
normalises the findings, ranks them by severity and writes a clean report.

**Key design choices**

| Goal | How VERTEX does it |
|------|--------------------|
| Reproducible runs | Fixed pipelines, timestamped output folders, per-step logs |
| Clean deliverable | HTML/MD/JSON reports group findings by **category**, not tool name |
| Safe by default | Web mode **requires** `--authorized`; `--dry-run` previews everything |
| Resilient | A missing tool is skipped and the scan continues |
| Terminal-first | Kali/Metasploit-style UI: ASCII banner, spinners, severity badges |

---

## 2. How it works

1. VERTEX parses the target and decides the mode (`web` or `code`).
2. It creates `vapt_results/<target>_<timestamp>/` with `raw/`, `logs/`,
   `reports/`.
3. It runs the pipeline stage by stage. Each external tool writes raw output to
   `raw/` and a log to `logs/`. A friendly, tool-free progress line is printed.
4. Parsers read the raw output and add normalised findings
   (`severity`, `category`, `title`, `target`, `detail`, `reference`).
5. Findings are de-duplicated, sorted by severity and written to
   `reports/report.{html,md,json}`.

**Sanitization:** reports never expose the underlying tools. Each finding gets a
category such as *Network Enumeration*, *HTTP Security Headers*,
*Vulnerability Detection*, *Static Code Analysis*, *Secret Detection*,
*Dependency Analysis* or *Injection Testing*. Console output uses the same
generic labels.

---

## 3. Installation

### 3.0 Automated installer

A convenience script is included:

```bash
./install.sh           # sets up 'vertex' command + Python libs + Go tools + nuclei templates
./install.sh --apt     # also installs apt packages (needs sudo)
./install.sh --check   # only report which tools are present
./install.sh --help    # all flags
```

Flags: `--apt`, `--go`, `--pip`, `--templates`, `--check`. With no flags it installs Python libs, Go tools, templates and symlinks `vertex` into `~/.local/bin`. If `~/.local/bin` is not in PATH, add: `export PATH="$HOME/.local/bin:$PATH"` to your shell rc. The manual steps in 3.1–3.5 do the same thing if you prefer full control.

### 3.1 Base

- Linux (built/tested on **Kali Linux**)
- Python **3.9+**

```bash
git clone <your-repo-url> vertex
cd vertex
chmod +x vertex.py
```

### 3.2 Python dependencies (optional but recommended)

```bash
python3 -m pip install --user requests beautifulsoup4 selenium
```

| Library | Needed for |
|---------|-----------|
| `requests` + `beautifulsoup4` | Form-based auto login |
| `selenium` (+ a browser + driver) | Browser login (JS/SPA, CAPTCHA, Cloudflare) |

### 3.3 System tools

```bash
sudo apt update
sudo apt install -y \
  nmap nikto whatweb wafw00f sqlmap feroxbuster \
  sslyze testssl.sh dirsearch nodejs npm chromium-driver
```

### 3.4 Go-based tools (ProjectDiscovery and others)

```bash
export PATH="$PATH:$HOME/go/bin"

go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/hahwul/dalfox/v2@latest
go install -v github.com/google/osv-scanner/v2/cmd/osv-scanner@latest
go install -v github.com/gitleaks/gitleaks/v8@latest
```

Update the vulnerability templates used by the scanner once:

```bash
nuclei -update-templates
```

### 3.5 Python-based security tools

```bash
pipx install semgrep
pipx install bandit      || python3 -m pip install --user bandit
pipx install pip-audit   || python3 -m pip install --user pip-audit
```

Optional secret scanner alternative:

```bash
curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
  | sh -s -- -b ~/.local/bin
```

### 3.6 Check what you have

VERTEX tells you what is missing during a scan (`[!] <module> not installed`).
You can also check manually:

```bash
for t in subfinder whatweb wafw00f naabu nmap httpx nuclei nikto sslyze \
         feroxbuster dalfox sqlmap semgrep bandit gitleaks osv-scanner \
         pip-audit npm npx; do
  command -v "$t" >/dev/null && echo "ok  $t" || echo "MISSING $t"
done
```

Missing tools are **not fatal** — the rest of the pipeline still runs.

---

## 4. First run

Run with no arguments to open the interactive console:

```bash
./vertex.py
```

```
╭──────────────────────────────────────────────────────────────────────────╮
│ VERTEX - Vulnerability Evaluation, Risk Testing & Exploitation Framework │
╰──────────────────────────────────────────────────────────────────────────╯

  SELECT A MODULE
  ────────────────────────────────────────────────────────────────────
   1   Web scan - passive (authorized)
   2   Web scan - deep (content discovery + injection)
   3   Authenticated login & save session
   4   Source code audit
   9   Help / usage examples
   0   Exit
```

Pick a number, answer the prompts, and the scan starts. The menu sets
`--authorized` for you on web scans.

Show help at any time:

```bash
./vertex.py --help
./vertex.py --version
```

---

## 5. Scan types

| Mode | Command | What it does |
|------|---------|--------------|
| Auto | `./vertex.py <target>` | Chooses `code` if the target is a directory, else `web` |
| Web (passive) | `./vertex.py URL --authorized` | Recon, ports, fingerprint, vuln templates, server config, TLS |
| Web (deep) | `./vertex.py URL --authorized --deep` | All of the above **plus** content discovery, XSS and SQL injection |
| Code (audit) | `./vertex.py ./path --mode code` | Dependencies, secrets, SAST, Python/JS checks, pattern scan |
| Dry run | `./vertex.py URL --authorized --dry-run` | Prints every command, executes nothing |

`--deep` on a web target also enables `nmap --script vuln` and runs the
injection stage (stage 7).

---

## 6. Web scan stages

Without `--deep`, stages 1–6 and 8 run; stage 7 is shown as skipped.

| # | Stage | Purpose | Under the hood |
|---|-------|---------|----------------|
| 1 | Passive reconnaissance | Subdomains, tech stack, WAF | subdomain enum, whatweb, wafw00f |
| 2 | Network / port enumeration | Open ports + service versions | naabu (top 1000), nmap `-sV -sC` |
| 3 | HTTP fingerprint & security headers | Server, title, tech, missing headers, CORS, banners | httpx + header analysis |
| 4 | Vulnerability & misconfiguration detection | CVEs, exposures, misconfig, default logins | nuclei templates |
| 5 | Web server configuration review | Server issues, dangerous files, CVE refs | nikto |
| 6 | TLS / transport security | Protocol/cipher problems, deprecated TLS | sslyze |
| 7 | Content discovery & injection (**deep only**) | Hidden paths, reflected XSS, SQL injection | feroxbuster, dalfox, sqlmap |
| 8 | Correlating findings & generating reports | De-dupe, rank, render HTML/MD/JSON | internal |

**Severity mapping** (rough): confirmed SQLi = critical; secrets / confirmed
vulns = high; deprecations, XSS, misconfig = medium; missing headers, weak
config = low; informative banners/tech = info.

---

## 7. Code audit stages

| # | Stage | Purpose |
|---|-------|---------|
| 1 | Dependency & supply-chain analysis | npm audit, pip-audit, osv-scanner |
| 2 | Secret detection | gitleaks (or trufflehog) |
| 3 | Static code analysis | semgrep security rulesets |
| 4 | Python security analysis | bandit |
| 5 | JavaScript security lint | eslint (if `node_modules` present) |
| 6 | Built-in pattern scan | regex checks for eval, `shell=True`, pickle, yaml, hardcoded secrets, SQL concat, etc. |
| 7 | Correlating findings & generating reports | de-dupe, rank, render |

Run it with:

```bash
./vertex.py /path/to/project --mode code --deep
```

Values of secrets are **redacted** in output (`(value redacted)`).

---

## 8. Authenticated scans

When a target has a login page with an **email** and **password** field,
VERTEX can log in first and reuse the session for every subsequent stage.

### 8.1 The essential flags

| Flag | Meaning |
|------|---------|
| `--login-url URL` | The login page URL (triggers authentication) |
| `--login-user USER` | Email / username |
| `--login-pass-env VAR` | Read the password from environment variable `VAR` |
| `--user-field NAME` | Form input name for email (auto-detected if omitted) |
| `--pass-field NAME` | Form input name for password (auto-detected if omitted) |
| `--extra-field name=value` | Add a hidden/CSRF field (repeatable) |

> **Never** put the password directly on the command line (`--login-pass`), it
> can appear in your shell history and process list. Use an env var or the
> secure prompt.

### 8.2 Simplest form-login

```bash
export VAPT_PASS='your-password'

./vertex.py https://app.example.com --authorized --deep \
  --login-url https://app.example.com/login \
  --login-user you@example.com
```

The password is read automatically from `VAPT_PASS`. VERTEX loads the login
page, finds the password input, guesses the email field, submits the form and
captures the session cookies.

### 8.3 Specify field names explicitly

If auto-detection picks the wrong inputs, read the field names from the page:

```bash
curl -s https://app.example.com/login | grep -i '<input'
# <input name="email"     type="email">
# <input name="password"  type="password">
# <input name="csrf_token" type="hidden" value="...">
```

Then run:

```bash
./vertex.py https://app.example.com --authorized --deep \
  --login-url https://app.example.com/login \
  --login-user you@example.com --login-pass-env VAPT_PASS \
  --user-field email --pass-field password
```

### 8.4 Custom env var / secure prompt

```bash
export APP_PASS='your-password'
./vertex.py https://app.example.com --authorized \
  --login-url https://app.example.com/login \
  --login-user you@example.com --login-pass-env APP_PASS
```

If no password variable is set and the tool is interactive, it prompts:

```
Password for you@example.com:
```

### 8.5 Confirm login succeeded

VERTEX treats login as successful if it detects new cookies, a redirect away
from the login page, or your explicit signal:

```bash
--login-success-url /dashboard        # final URL contains this
--login-success-regex 'Log out'       # body matches this regex
```

### 8.6 Save and reuse a session

Do the login once, save cookies, then reuse (skips login on later runs):

```bash
# 1) authenticate and stop
./vertex.py https://app.example.com --authorized --login-only \
  --login-url https://app.example.com/login \
  --login-user you@example.com --login-pass-env VAPT_PASS \
  --session-file ~/app.session.json

# 2) scan with the saved session
./vertex.py https://app.example.com --authorized --deep \
  --use-session ~/app.session.json
```

Sessions are also written to `raw/session.json` and `raw/cookies.txt`
(Netscape format, reusable by curl/Burp).

### 8.7 JS / SPA login, CAPTCHA, Cloudflare

Form login fails on JavaScript-driven logins or when a challenge appears. Use a
real browser:

```bash
./vertex.py https://app.example.com --authorized --deep \
  --login-url https://app.example.com/login \
  --login-user you@example.com --login-pass-env VAPT_PASS \
  --login-method browser --no-headless --browser-wait 15
```

`--no-headless` shows the browser so you can solve the CAPTCHA/challenge
manually; VERTEX then captures cookies and browser storage (including JWTs,
reused as a bearer token).

| Browser options | Meaning |
|-----------------|---------|
| `--login-method form\|browser\|auto` | Strategy (default `auto`: form, then browser) |
| `--browser chromium\|firefox` | Browser engine (default chromium) |
| `--driver-path PATH` | WebDriver path (default `/usr/bin/chromedriver` or geckodriver) |
| `--no-headless` | Show the browser window |
| `--browser-wait SEC` | Wait after submit (default 8) |
| `--insecure` | Ignore TLS errors during login |

### 8.8 Manual cookies / headers

Already have a session cookie? Pass it directly:

```bash
./vertex.py https://app.example.com --authorized --deep \
  --cookie 'session=abc123; csrftoken=xyz' \
  --header 'X-API-Key: your-key'
```

Cookies/headers are attached to the supporting tools automatically.

### 8.9 If login fails

By default VERTEX aborts rather than scan unauthenticated. To scan anyway:

```bash
--allow-anon
```

---

## 9. Running the scan

```bash
# Passive web scan
./vertex.py https://app.example.com --authorized

# Deep web scan with auth
export VAPT_PASS='pw'
./vertex.py https://app.example.com --authorized --deep \
  --login-url https://app.example.com/login \
  --login-user you@example.com --user-field email --pass-field password

# Host / IP with explicit port
./vertex.py 10.0.0.5:8443 --authorized

# Source audit
./vertex.py ./my-app --mode code --deep

# Preview commands only
./vertex.py https://app.example.com --authorized --dry-run

# Show raw commands while scanning
./vertex.py https://app.example.com --authorized -v
```

You will see numbered stages, a progress line per module and a final severity
summary:

```
▌ [4/8] Vulnerability & misconfiguration detection
      ✓ Testing vulnerabilities  276.1s
  [+] Testing vulnerabilities  (33 finding(s))
...
════════════════════════════════════════════════════════════════════
  SCAN SUMMARY
════════════════════════════════════════════════════════════════════
   CRITICAL      0
     HIGH        0
    MEDIUM       0
     LOW        27
     INFO       22
  TOTAL      49
```

---

## 10. Output and reports

Every run writes to `vapt_results/<target>_<YYYYmmdd_HHMMSS>/` (absolute path
is printed in the summary):

```
vapt_results/
└── https_app.example.com_20261214_005020/
    ├── raw/                     # raw tool output
    │   ├── nmap.xml
    │   ├── nuclei.jsonl
    │   ├── session.json         # captured auth session (if any)
    │   └── cookies.txt          # Netscape cookies
    ├── logs/                    # per-module logs
    │   ├── 04_naabu.log
    │   └── 07_nuclei.log
    └── reports/
        ├── report.html          # styled, dark-theme dashboard
        ├── report.md            # Markdown
        └── report.json          # structured data
```

Open the report:

```bash
xdg-open vapt_results/<target>_<timestamp>/reports/report.html
# or
cat vapt_results/<target>_<timestamp>/reports/report.md
```

Custom output directory:

```bash
./vertex.py https://app.example.com --authorized --out ~/engagements/acme
```

### Report contents

- **Severity cards** — Critical / High / Medium / Low / Info counts.
- **Findings table** — severity, category, title, target, detail.
- **Module log** — which stages ran/skipped (tool names removed).
- Reports are **tool-free**: the client sees findings, not your toolchain.

### report.json shape

```json
{
  "framework": "VERTEX",
  "version": "1.1.0",
  "mode": "web",
  "target": "https://app.example.com",
  "resolved_url": "https://app.example.com",
  "host": "app.example.com",
  "generated_at": "2026-12-14 00:50:19",
  "findings_total": 49,
  "severity_counts": {"critical":0,"high":0,"medium":0,"low":27,"info":22},
  "findings": [
    {
      "severity": "low",
      "category": "HTTP Security Headers",
      "title": "Missing Content-Security-Policy header",
      "target": "https://app.example.com",
      "detail": "",
      "reference": "",
      "found_at": "2026-12-14 00:50:21"
    }
  ]
}
```

---

## 11. Options reference

```
usage: VERTEX [-h] [--mode {auto,web,code}] [--authorized] [--deep]
              [--cookie COOKIE] [--header 'Name: Value'] ...
              target
```

### General

| Option | Description |
|--------|-------------|
| `target` | URL, host, IP, `host:port`, or local source directory |
| `--mode {auto,web,code}` | Force a mode (default `auto`) |
| `--authorized` | **Required** for web mode: confirm written permission |
| `--deep` | Aggressive checks: content discovery, XSS, SQLi, nmap vuln scripts |
| `--cookie COOKIE` | Session cookie for authenticated scans |
| `--header 'Name: Value'` | Extra HTTP header (repeatable) |
| `--out DIR` | Custom output directory |
| `--dry-run` | Print commands, execute nothing |
| `--verbose`, `-v` | Show raw commands while scanning |
| `--no-anim` | Disable the startup animation |
| `--version` | Print version |
| `-h`, `--help` | Show help |

### Authentication / session

| Option | Description |
|--------|-------------|
| `--login-url URL` | Login page; triggers authentication |
| `--login-user USER` | Email/username (or `VAPT_USER`) |
| `--login-pass PASS` | Password inline (**not recommended**) |
| `--login-pass-env VAR` | Read password from env var `VAR` |
| `--user-field NAME` | Email/username input name |
| `--pass-field NAME` | Password input name |
| `--extra-field name=value` | Extra form field, e.g. CSRF (repeatable) |
| `--login-method {auto,form,browser}` | Login strategy (default `auto`) |
| `--login-success-regex REGEX` | Body regex indicating success |
| `--login-success-url SUBSTR` | Final URL substring indicating success |
| `--session-file PATH` | Where to save the session JSON |
| `--use-session PATH` | Load a saved session (skips login) |
| `--browser {chromium,firefox}` | Browser for browser login |
| `--driver-path PATH` | WebDriver binary path |
| `--no-headless` | Show the browser (solve CAPTCHA) |
| `--browser-wait SEC` | Wait after submit (default 8) |
| `--insecure` | Ignore TLS errors during form login |
| `--login-only` | Authenticate + save session, then stop |
| `--allow-anon` | Continue unauthenticated if login fails |

---

## 12. Environment variables

| Variable | Purpose |
|----------|---------|
| `VAPT_USER` | Default username if `--login-user` omitted |
| `VAPT_PASS` | Default password if `--login-pass-env`/`--login-pass` omitted |
| `VERTEX_NO_ANIM` | Disable startup animation (any value) |
| `NO_COLOR` | Disable ANSI colors |
| `FORCE_COLOR` | Force colors on (`1`) or off (`0`) |

---

## 13. Exit codes

| Code | Meaning |
|------|---------|
| `0` | Completed (reports written) |
| `2` | Missing authorization / usage error / unparseable target |
| `3` | Login failed and `--allow-anon` not set (nothing to do) |
| `130` | Interrupted (Ctrl-C) |

---

## 14. Troubleshooting / FAQ

**A stage shows `[!] ... not installed`.**
Install that tool (section 3) or ignore it — the scan continues. Use `-v` to
see the exact command being attempted.

**Nothing appears for stage 7.**
Stage 7 (content discovery + injection) runs only with `--deep`. Without it the
stage is shown as skipped. Also, XSS/SQLi tests require query parameters in the
target URL.

**Login failed / abort exit 3.**
Check field names (`--user-field` / `--pass-field`), add CSRF with
`--extra-field`, or use `--login-method browser --no-headless`. Add
`--login-success-url`/`--login-success-regex` to confirm success. Use
`--allow-anon` to continue anyway.

**Browser login errors (`driver`/`selenium`).**
Install `selenium`, a browser (chromium/firefox) and the matching driver
(`chromium-driver` / `geckodriver`); or pass `--driver-path`.

**TLS stage shows ✗.**
The TLS analyzer exited non-zero — often because it is not installed or the
target blocks it. Enable `-v` to see the failing command.

**Colors look wrong / logs are noisy.**
Use `NO_COLOR=1` (no colors) or `VERTEX_NO_ANIM=1` (no animation) for clean,
pipe-friendly output.

**Can I use it in scripts/CI?**
Yes. Output auto-disables animation/colors when not a TTY, and exit codes are
stable. Use `--out` and parse `reports/report.json`.

**Are tool names in the report?**
No. Reports show categories only. Toolchain details stay in `raw/` and `logs/`
on your machine.

---

## 15. Legal notice

VERTEX is intended **only** for lawful security testing, education and research
on systems you own or are **explicitly authorized in writing** to test.

- Do **not** use it against systems without permission — that is illegal in most
  jurisdictions.
- You are solely responsible for defining and respecting your scope.
- The authors provide this software "as is", without warranty, and accept no
  liability for misuse or damage.

By using VERTEX you agree to these terms.
