# VERTEX

**Vulnerability Evaluation, Risk Testing & Exploitation Framework**

VERTEX is a single-file, Kali-style command line orchestrator for **authorized**
web application penetration testing and **source-code security auditing**. It
chains the best open-source security tooling into one reproducible run and
produces a clean, client-ready report (HTML / Markdown / JSON) that exposes the
**findings** without revealing the underlying toolchain.

```
 ██╗   ██╗ ███████╗ ██████╗  ████████╗ ███████╗ ██╗  ██╗
 ██║   ██║ ██╔════╝ ██╔══██╗ ╚══██╔══╝ ██╔════╝ ╚██╗██╔╝
 ██║   ██║ █████╗   ██████╔╝    ██║    █████╗    ╚███╔╝
 ╚██╗ ██╔╝ ██╔══╝   ██╔══██╗    ██║    ██╔══╝    ██╔██╗
  ╚████╔╝  ███████╗ ██║  ██║    ██║    ███████╗ ██╔╝ ██╗
   ╚═══╝   ╚══════╝ ╚═╝  ╚═╝    ╚═╝    ╚══════╝ ╚═╝  ╚═╝
```

> **Authorized use only.** Only run VERTEX against systems you own or have
> explicit written permission to test. You are responsible for your scope.

---

## Features

- **Two scan modes** — dynamic web VAPT and static source-code audit (auto-detected).
- **Passive or deep** — `--deep` adds content discovery, XSS and SQL-injection testing.
- **Authenticated scans** — form login (auto field detection), headless browser
  login for JS/SPA and CAPTCHA/Cloudflare, plus save/reuse sessions.
- **8-stage web pipeline** and **7-stage code pipeline**, always clearly numbered.
- **Live progress UI** — ASCII banner, colored severity badges, Metasploit-style
  boot animation and per-module spinners (no raw tool names shown).
- **Sanitized reports** — findings are grouped by category, tool names are
  stripped out of HTML/Markdown/JSON and the console.
- **Single file, low footprint** — the engine is `vertex.py`; heavy lifting is
  done by well-known OSS tools already available on Kali.

---

## Requirements

- Linux (developed on **Kali Linux**), Python **3.9+**
- Optional Python libs for authenticated scans: `requests`, `beautifulsoup4`,
  `selenium`
- External security tools for the full pipeline (see **Installation**)

VERTEX degrades gracefully: any missing tool is reported as `[-]`/`[!]` and the
scan continues with the rest.

---

## Installation

### 1. Get the code

```bash
git clone https://github.com/BlackoutCoder-69/VERTEX.git vertex
cd vertex
chmod +x vertex.py
```

### Automated installer (optional)

```bash
./install.sh            # sets up 'vertex' command + Python libs + Go tools + templates
./install.sh --apt      # also installs apt packages (needs sudo)
./install.sh --check    # just report which tools are present
```

This also symlinks `vertex` into `~/.local/bin` (so you can run `vertex ...` after adding it to PATH). See `./install.sh --help`.

Manual steps below are equivalent.

### 2. Python dependencies

```bash
python3 -m pip install --user requests beautifulsoup4 selenium
# or: pipx install ... (pyproject not required)
```

### 3. Security tools (Kali / Debian)

```bash
sudo apt update
sudo apt install -y \
  nmap nikto whatweb wafw00f sqlmap feroxbuster \
  sslyze testssl.sh dirsearch nodejs npm chromium-driver
```

### 4. Go-based tools (ProjectDiscovery + friends)

```bash
# make sure ~/go/bin is on PATH
export PATH="$PATH:$HOME/go/bin"

go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/hahwul/dalfox/v2@latest
go install -v github.com/google/osv-scanner/v2/cmd/osv-scanner@latest
go install -v github.com/gitleaks/gitleaks/v8@latest
```

### 5. Python-based tools

```bash
pipx install semgrep
pipx install bandit        || python3 -m pip install --user bandit
pipx install pip-audit     || python3 -m pip install --user pip-audit
# trufflehog (optional alternative to gitleaks)
curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh \
  | sh -s -- -b ~/.local/bin
```

Verify what VERTEX can see:

```bash
./vertex.py --help
```

Missing tools simply show as `[!] ... not installed` during a scan.

---

## Quick start

```bash
# Interactive menu (no arguments)
./vertex.py

# List available tools (and installed ones)
./vertex.py tools

# Run any installed tool by name (passthrough args)
./vertex.py run nmap -- -sV -Pn 127.0.0.1

# Passive web scan of an authorized target
./vertex.py https://app.example.com --authorized

# Deep web scan (content discovery + XSS/SQLi)
./vertex.py https://app.example.com --authorized --deep

# Source-code audit of a local project
./vertex.py ./my-app --mode code --deep

# Preview every command without executing (great for learning)
./vertex.py 10.0.0.5 --authorized --dry-run
```

### Authenticated scan (email + password)

```bash
export VAPT_PASS='your-password'      # never put passwords on the command line

./vertex.py https://app.example.com --authorized --deep \
  --login-url https://app.example.com/login \
  --login-user you@example.com \
  --user-field email --pass-field password
```

Save the session once, reuse it later:

```bash
./vertex.py https://app.example.com --authorized --login-only \
  --login-url https://app.example.com/login \
  --login-user you@example.com --session-file ~/app.session.json

./vertex.py https://app.example.com --authorized --deep \
  --use-session ~/app.session.json
```

Full details, every flag and screenshots of each stage are in
**[USERGUIDE.md](USERGUIDE.md)**.

---

## Output

Every run creates a timestamped folder:

```
vapt_results/<target>_<YYYYmmdd_HHMMSS>/
├── raw/        # raw scan output + session.json + cookies.txt
├── logs/       # per-module logs
└── reports/
    ├── report.html   # styled, dark-theme dashboard
    ├── report.md     # Markdown
    └── report.json   # machine-readable
```

Open the HTML report:

```bash
xdg-open vapt_results/<target>_<timestamp>/reports/report.html
```

Reports are **sanitized**: findings show a generic *Category* instead of the
tool name, so the deliverable is clean for clients.

---

## Disclaimer

VERTEX is provided for **legal, authorized security testing and education only**.
Using it against systems without permission is illegal. The authors accept no
liability for misuse or damage. See `USERGUIDE.md` for the full legal notice.
