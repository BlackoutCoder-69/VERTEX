#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
VERTEX - Vulnerability Evaluation, Risk Testing & Exploitation Framework
=======================================================================
vertex.py - VERTEX web VAPT + source-code audit orchestrator
=======================================================================
Chains the industry-standard OSS tooling that is already installed on Kali
into one reproducible run and produces a deduplicated JSON / HTML / Markdown
report.

AUTHORIZATION: Only run the `web` mode against assets you own or are
explicitly authorized in writing to test. `--authorized` is mandatory for
web targets. Use `--dry-run` to just print the commands.

Examples
--------
  # No arguments -> interactive console menu
  ./vertex.py

  # Full dynamic scan of your own app
  ./vertex.py https://app.example.com --authorized

  # Authenticated + aggressive (content discovery, injection tests)
  ./vertex.py https://app.example.com --authorized --deep \
        --cookie "session=abc123" --header "X-API-Key: xyz"

  # Auto-login with email/password (form or headless browser), grab session
  ./vertex.py https://app.example.com --authorized --deep \
        --login-url https://app.example.com/login \
        --login-user me@example.com --login-pass-env APP_PASS

  # CAPTCHA/Cloudflare present? show the browser so you can solve it once
  ./vertex.py https://app.example.com --authorized --deep --no-headless \
        --login-url https://app.example.com/login --login-user me@example.com \
        --login-pass-env APP_PASS

  # Just log in, save the session, reuse it later (no scan)
  ./vertex.py https://app.example.com --authorized --login-only \
        --login-url https://app.example.com/login --login-user me@example.com \
        --login-pass-env APP_PASS --session-file ~/app.session.json
  ./vertex.py https://app.example.com --authorized --deep \
        --use-session ~/app.session.json

  # Static audit of a local codebase (no network)
  ./vertex.py ./my-app --mode code --deep

  # See every command without executing anything
  ./vertex.py 10.0.0.5 --authorized --dry-run

Credentials: pass the password via --login-pass-env / VAPT_PASS (never in
shell history/process list). Field names are auto-detected; override with
--user-field / --pass-field, and add hidden fields (CSRF) with --extra-field.
The captured cookies are saved as raw/session.json and raw/cookies.txt.

Exit codes: 0 ok, 2 missing authorization/usage, 3 nothing to do.
"""

from __future__ import annotations

import argparse
import datetime as dt
import getpass
import html
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse, urljoin

VERSION = "1.1.0"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_COLORS = {
    "critical": "#7f1d1d", "high": "#dc2626", "medium": "#c2410c",
    "low": "#a16207", "info": "#1d4ed8",
}

# Public-facing categories. Reports show these instead of concrete tool names
# so the deliverable only exposes the finding, not the toolchain behind it.
CATEGORY_MAP = {
    "nmap": "Network Enumeration",
    "nmap-script": "Vulnerability Detection",
    "naabu": "Network Enumeration",
    "subfinder": "Reconnaissance",
    "nuclei": "Vulnerability Detection",
    "nikto": "Web Server Configuration",
    "headers": "HTTP Security Headers",
    "httpx": "Technology Fingerprinting",
    "whatweb": "Technology Fingerprinting",
    "wafw00f": "Technology Fingerprinting",
    "sslyze": "Transport Security (TLS)",
    "dalfox": "Injection Testing",
    "sqlmap": "Injection Testing",
    "feroxbuster": "Content Discovery",
    "semgrep": "Static Code Analysis",
    "bandit": "Static Code Analysis",
    "builtin-sast": "Static Code Analysis",
    "eslint": "Static Code Analysis",
    "gitleaks": "Secret Detection",
    "trufflehog": "Secret Detection",
    "npm-audit": "Dependency Analysis",
    "pip-audit": "Dependency Analysis",
    "osv": "Dependency Analysis",
}


def category_for(tool: str) -> str:
    return CATEGORY_MAP.get(tool, "Security Finding")


_TOOL_WORDS = re.compile(
    r"\b(subfinder|whatweb|wafw00f|naabu|nmap|httpx|nuclei|nikto|sslyze|"
    r"dalfox|sqlmap|feroxbuster|semgrep|bandit|trufflehog|gitleaks|"
    r"osv-scanner|osv|pip-audit|eslint|npx|npm)\b", re.I)


def redact(text: str) -> str:
    """Remove concrete tool names from a string shown in reports/UI."""
    text = _TOOL_WORDS.sub("", text or "")
    text = re.sub(r"\(\s*\)", "", text)
    text = re.sub(r"`\s*`", "", text)
    text = re.sub(r"^\s*[:\-]\s*", "", text)
    text = re.sub(r"\s+(or|and|/)\s*$", "", text)
    text = re.sub(r"\s{2,}", " ", text).strip()
    return text


# ---------------------------------------------------------------- console UI

def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    force = os.environ.get("FORCE_COLOR")
    if force is not None:
        return force not in ("", "0", "false", "False")
    try:
        return sys.stdout.isatty()
    except Exception:  # noqa: BLE001
        return False


COLOR = _supports_color()


class C:
    RESET = "\033[0m" if COLOR else ""
    BOLD = "\033[1m" if COLOR else ""
    DIM = "\033[2m" if COLOR else ""
    RED = "\033[31m" if COLOR else ""
    GREEN = "\033[32m" if COLOR else ""
    YELLOW = "\033[33m" if COLOR else ""
    BLUE = "\033[34m" if COLOR else ""
    MAGENTA = "\033[35m" if COLOR else ""
    CYAN = "\033[36m" if COLOR else ""
    GREY = "\033[90m" if COLOR else ""
    WHITE = "\033[97m" if COLOR else ""


SEV_BADGE = {
    "critical": "\033[1;97;41m",
    "high": "\033[1;97;101m",
    "medium": "\033[1;30;103m",
    "low": "\033[1;30;106m",
    "info": "\033[1;97;44m",
}

GLYPH_STYLE = {
    "ran": C.GREEN, "skipped": C.GREY, "missing": C.YELLOW,
    "timeout": C.MAGENTA, "error": C.RED, "empty": C.GREY,
}


def col(text, *styles) -> str:
    if not COLOR or not styles:
        return str(text)
    return "".join(styles) + str(text) + C.RESET


def badge(sev: str) -> str:
    sev = sev.lower()
    if not COLOR:
        return f"[{sev.upper()}]"
    return f"{SEV_BADGE.get(sev, '')} {sev.upper():^8} {C.RESET}"


def rule(char: str = "─", width: int = 68, style: str = C.CYAN) -> str:
    return col(char * width, style)


BANNER = r"""
 ██╗   ██╗ ███████╗ ██████╗  ████████╗ ███████╗ ██╗  ██╗
 ██║   ██║ ██╔════╝ ██╔══██╗ ╚══██╔══╝ ██╔════╝ ╚██╗██╔╝
 ██║   ██║ █████╗   ██████╔╝    ██║    █████╗    ╚███╔╝
 ╚██╗ ██╔╝ ██╔══╝   ██╔══██╗    ██║    ██╔══╝    ██╔██╗
  ╚████╔╝  ███████╗ ██║  ██║    ██║    ███████╗ ██╔╝ ██╗
   ╚═══╝   ╚══════╝ ╚═╝  ╚═╝    ╚═╝    ╚══════╝ ╚═╝  ╚═╝
"""

TOOL_NAME = "VERTEX"
TOOL_TAGLINE = ("VERTEX - Vulnerability Evaluation, Risk Testing "
                "& Exploitation Framework")


def banner(subtitle: str = "") -> None:
    print(col(BANNER, C.CYAN, C.BOLD))
    tag = " " + TOOL_TAGLINE + " "
    print(col("╭" + "─" * len(tag) + "╮", C.CYAN))
    print(col("│", C.CYAN) + col(tag, C.WHITE, C.BOLD) + col("│", C.CYAN))
    print(col("╰" + "─" * len(tag) + "╯", C.CYAN))
    if subtitle:
        print(col("  " + subtitle, C.GREY))
    print()


def section(title: str) -> None:
    print()
    print(col("▌ ", C.CYAN) + col(title, C.BOLD, C.WHITE))


def info(msg: str) -> None:
    print(col("  [*] ", C.CYAN, C.BOLD) + msg)


def warn(msg: str) -> None:
    print(col("  [!] ", C.YELLOW, C.BOLD) + col(msg, C.YELLOW))


def ok(msg: str) -> None:
    print(col("  [+] ", C.GREEN, C.BOLD) + msg)


# Friendly, tool-free labels shown while a module runs.
MODULE_LABELS = {
    "subfinder": "Discovering subdomains",
    "whatweb": "Fingerprinting web stack",
    "wafw00f": "Detecting web firewall",
    "naabu": "Enumerating open ports",
    "nmap": "Probing services",
    "httpx": "Probing HTTP service",
    "nuclei": "Testing vulnerabilities",
    "nikto": "Reviewing server configuration",
    "sslyze": "Analyzing TLS configuration",
    "feroxbuster": "Discovering content",
    "dalfox": "Testing for XSS",
    "sqlmap": "Testing for injection",
    "semgrep": "Analyzing source code",
    "bandit": "Auditing Python code",
    "eslint": "Linting JavaScript",
    "gitleaks": "Scanning for secrets",
    "trufflehog": "Scanning for secrets",
    "osv-scanner": "Checking dependencies",
    "osv": "Checking dependencies",
    "pip-audit": "Checking Python dependencies",
    "npm": "Checking JS dependencies",
    "builtin-sast": "Pattern-scanning source",
    "login-form": "Authenticating",
    "login-browser": "Authenticating (browser)",
    "resolve": "Resolving target",
    "report": "Correlating findings",
}


def display_name(name: str) -> str:
    low = name.lower()
    for key, label in MODULE_LABELS.items():
        if key in low:
            return label
    return name


class Spinner:
    """Animated progress indicator that never reveals the underlying tool."""

    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, label: str, enabled: bool = True):
        self.label = label
        self.enabled = enabled and COLOR and sys.stdout.isatty()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._width = 0

    def __enter__(self) -> "Spinner":
        if self.enabled:
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        return self

    def _spin(self) -> None:
        i = 0
        while not self._stop.is_set():
            frame = self.FRAMES[i % len(self.FRAMES)]
            line = col(f"  {frame} ", C.CYAN) + self.label + " …"
            self._width = len(self.label) + 8
            sys.stdout.write("\r" + line)
            sys.stdout.flush()
            i += 1
            self._stop.wait(0.08)

    def __exit__(self, *exc) -> None:
        if not self.enabled:
            return
        self._stop.set()
        if self._thread:
            self._thread.join()
        sys.stdout.write("\r" + " " * self._width + "\r")
        sys.stdout.flush()


def run_line(label: str, rc: int, dur: float) -> None:
    mark = col("✓", C.GREEN) if rc in (0, 1) else col("✗", C.RED)
    print(f"      {mark} {label}  {col(f'{dur:.1f}s', C.GREY)}")


BOOT_STEPS = [
    "Loading engine",
    "Initializing recon modules",
    "Linking vulnerability database",
    "Preparing reporting engine",
    "Arming scanner",
]


def animate_boot(disabled: bool = False) -> None:
    """Metasploit-style startup progress bar. TTY-only and tool-free."""
    if disabled or not COLOR or not sys.stdout.isatty() \
            or os.environ.get("VERTEX_NO_ANIM"):
        return
    bar_w = 30
    per = 0.022
    for idx, label in enumerate(BOOT_STEPS):
        for j in range(9):
            pct = int(((idx + (j + 1) / 9) / len(BOOT_STEPS)) * 100)
            filled = min(bar_w, int(bar_w * pct / 100))
            bar = "█" * filled + "░" * (bar_w - filled)
            frame = Spinner.FRAMES[(idx * 9 + j) % len(Spinner.FRAMES)]
            line = (col(f"  {frame} ", C.CYAN, C.BOLD)
                    + f"{label:<28} "
                    + col(f"[{bar}]", C.GREEN) + f" {pct:3d}%")
            sys.stdout.write("\r" + line + "    ")
            sys.stdout.flush()
            time.sleep(per)
    for j in range(5):
        bar = "█" * bar_w
        frame = Spinner.FRAMES[j % len(Spinner.FRAMES)]
        line = (col(f"  {frame} ", C.GREEN, C.BOLD)
                + f"{'Ready':<28} "
                + col(f"[{bar}]", C.GREEN) + " 100%")
        sys.stdout.write("\r" + line + "    ")
        sys.stdout.flush()
        time.sleep(0.05)
    sys.stdout.write("\r" + " " * 96 + "\r")
    print(col("  [+] Engine ready.", C.GREEN, C.BOLD))


MENU_ITEMS = [
    ("1", "Web scan - passive (authorized)"),
    ("2", "Web scan - deep (content discovery + injection)"),
    ("3", "Authenticated login & save session"),
    ("4", "Source code audit"),
    ("9", "Help / usage examples"),
    ("0", "Exit"),
]


def interactive_menu(argv: list[str] | None = None):
    while True:
        banner(col("interactive console", C.GREY))
        print(col("  SELECT A MODULE", C.BOLD, C.WHITE))
        print(rule())
        for key, label in MENU_ITEMS:
            num = col(f" {key} ", C.CYAN, C.BOLD)
            print(f"  {num}  {label}")
        print(rule())
        try:
            choice = input(col("vapt » ", C.GREEN, C.BOLD)).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return None

        def ask(prompt: str, default: str = "") -> str:
            suffix = col(f" [{default}]", C.DIM) if default else ""
            try:
                val = input(col(f"  {prompt}", C.GREY) + suffix + ": ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return default
            return val or default

        if choice in ("0", "q", "quit", "exit"):
            return None
        if choice in ("9", "h", "help", "-h", "--help"):
            return ["--help"]
        if choice == "4":
            target = ask("Source directory", ".")
            out = [target, "--mode", "code"]
            if ask("Deep scan? (y/N)", "n").lower().startswith("y"):
                out.append("--deep")
            return out
        if choice in ("1", "2", "3"):
            target = ask("Target URL / host / IP")
            if not target:
                warn("a target is required")
                continue
            out = [target, "--authorized"]
            if choice == "2":
                out.append("--deep")
            cookie = ask("Session cookie (optional)")
            if cookie:
                out += ["--cookie", cookie]
            if choice == "3":
                out.append("--login-only")
            login_url = ask("Login URL (optional)")
            if login_url:
                out += ["--login-url", login_url]
                out += ["--login-user", ask("Username / email")]
                pass_env = ask("Password env var name", "VAPT_PASS")
                if pass_env:
                    out += ["--login-pass-env", pass_env]
            return out
        warn("invalid choice, try again")

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp",
              ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".pdf", ".zip"}
SKIP_DIRS = {".git", "node_modules", "dist", "build", ".next", ".cache",
             "vendor", "__pycache__", ".venv", "venv", ".idea", ".vscode"}
CODE_EXTS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".php",
             ".rb", ".java", ".go", ".cs", ".html", ".htm", ".vue", ".svelte"}

INSTALL_HINTS = {
    "semgrep":     "pipx install semgrep   (or: python3 -m pip install --user semgrep)",
    "gitleaks":    "go install github.com/gitleaks/gitleaks/v8@latest",
    "trufflehog":  "curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b ~/.local/bin",
    "bandit":      "python3 -m pip install --user bandit",
    "pip-audit":   "python3 -m pip install --user pip-audit",
    "osv-scanner": "go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest",
    "testssl.sh":  "sudo apt install testssl.sh",
    "dirsearch":   "sudo apt install dirsearch",
}


# ---------------------------------------------------------------- utilities

def which(cmd: str) -> str | None:
    return shutil.which(cmd)


def sh(cmd: list[str]) -> str:
    return " ".join(shlex.quote(str(c)) for c in cmd)


def slugify(text: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("._-")
    return s[:80] or "target"


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def now_iso() -> str:
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def dedupe_url(u: str) -> str:
    return u.rstrip("/") or u


# ---------------------------------------------------------------- context

class Scanner:
    def __init__(self, target: str, args: argparse.Namespace):
        self.target = target
        self.args = args
        self.findings: list[dict] = []
        self.steps: list[dict] = []
        self._seen: set = set()
        self.dry = args.dry_run
        self.headers = args.header or []
        self.cookie = args.cookie or ""
        self.out = (Path(args.out) if args.out else Path(
            f"vapt_results/{slugify(target)}_{dt.datetime.now():%Y%m%d_%H%M%S}")
        ).resolve()
        self.raw = self.out / "raw"
        self.logs = self.out / "logs"
        self.reports = self.out / "reports"
        for d in (self.raw, self.logs, self.reports):
            d.mkdir(parents=True, exist_ok=True)

        # resolved target pieces
        self.url = ""
        self.host = ""
        self.port: int | None = None
        self.scheme = ""
        self.ports_found: list[int] = []

    # -- bookkeeping -------------------------------------------------------
    def add(self, tool: str, severity: str, title: str, target: str = "",
            detail: str = "", ref: str = "") -> None:
        sev = (severity or "info").lower()
        if sev in ("moderate", "warning"):
            sev = "medium"
        if sev in ("error", "important"):
            sev = "high"
        if sev not in SEV_ORDER:
            sev = "info"
        key = (tool, title, target, detail[:120])
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append({
            "tool": tool, "severity": sev, "title": title.strip(),
            "target": target, "detail": detail.strip()[:4000], "reference": ref,
            "found_at": now_iso(),
        })

    def step(self, name: str, status: str, note: str = "") -> None:
        self.steps.append({"name": name, "status": status, "note": note,
                           "ts": now_iso()})
        glyph = {"ran": "+", "skipped": "-", "missing": "!", "timeout": "T",
                 "error": "x", "empty": "."}.get(status, "?")
        style = GLYPH_STYLE.get(status, C.GREY)
        label = display_name(name)
        head = col(f"  [{glyph}] ", style, C.BOLD) + label
        shown = redact(note)
        if shown:
            head += col(f"  ({shown})", C.GREY)
        print(head)

    # -- process runner ----------------------------------------------------
    def run(self, cmd: list[str], log_name: str, timeout: int = 900,
            show: bool = True, cwd: str | Path | None = None) -> tuple[int, str]:
        exe = cmd[0]
        if not which(exe):
            self.step(log_name, "missing", f"`{exe}` not installed")
            return 127, ""
        if self.dry:
            if show:
                where = f"   (cwd={cwd})" if cwd else ""
                print(col(f"    [dry] {sh(cmd)}{where}", C.GREY))
            return 0, ""
        log_path = self.logs / f"{log_name}.log"
        label = display_name(log_name)
        t0 = time.time()
        if show and getattr(self.args, "verbose", False):
            print(col(f"    $ {sh(cmd)}", C.CYAN))
        try:
            with Spinner(label, enabled=show):
                proc = subprocess.run(cmd, capture_output=True, timeout=timeout,
                                      cwd=str(cwd) if cwd else None)
            out = proc.stdout
            err = proc.stderr
            rc = proc.returncode
        except subprocess.TimeoutExpired as e:
            out = e.stdout or b""
            err = (e.stderr or b"") + b"\n[TIMEOUT]"
            rc = 124
        except Exception as e:  # noqa: BLE001
            out = b""
            err = f"[EXEC ERROR] {e}".encode()
            rc = 126
        dur = time.time() - t0
        with open(log_path, "wb") as fh:
            fh.write(out)
            if err:
                fh.write(b"\n--- STDERR ---\n")
                fh.write(err)
        if show:
            run_line(label, rc, dur)
        return rc, out.decode("utf-8", "replace")

    def have(self, tool: str) -> bool:
        return which(tool) is not None

    # -- target resolution -------------------------------------------------
    def resolve(self) -> bool:
        t = self.target
        if t.startswith(("http://", "https://")):
            u = urlparse(t)
            self.host = u.hostname or ""
            self.scheme = u.scheme
            self.port = u.port or (443 if u.scheme == "https" else 80)
            self.url = dedupe_url(f"{u.scheme}://{u.netloc}")
            return bool(self.host)

        hostport = t.split("/", 1)[0]
        if hostport.startswith("["):  # ipv6
            self.host = hostport
            self.url = f"https://{hostport}"
            self.scheme = "https"
            self.port = 443
            return True
        if hostport.count(":") == 1:
            h, p = hostport.rsplit(":", 1)
            self.host = h
            try:
                self.port = int(p)
            except ValueError:
                self.port = None
        else:
            self.host = hostport

        # let httpx figure out http vs https when scheme is unknown
        if self.have("httpx") and not self.dry:
            rc, out = self.run(
                ["httpx", "-u", hostport, "-silent", "-json", "-no-color",
                 "-timeout", "8", "-retries", "0"],
                "00_resolve_httpx", timeout=40, show=False)
            for line in out.splitlines():
                try:
                    obj = json.loads(line)
                    if obj.get("url"):
                        u = urlparse(obj["url"])
                        self.url = dedupe_url(f"{u.scheme}://{u.netloc}")
                        self.scheme = u.scheme
                        self.port = u.port or (443 if u.scheme == "https" else 80)
                        break
                except json.JSONDecodeError:
                    continue
        if not self.url:
            self.scheme = "https"
            self.port = self.port or 443
            self.url = f"https://{hostport}"
        return True

    # -- auth helper -------------------------------------------------------
    def auth_headers(self) -> list[str]:
        hs = list(self.headers)
        if self.cookie:
            hs.append(f"Cookie: {self.cookie}")
        return hs

    def add_header_args(self, tool: str) -> list[str]:
        """Return tool-specific header/cookie flags."""
        out: list[str] = []
        hs = self.auth_headers()
        if not hs:
            return out
        if tool in ("nuclei", "httpx", "feroxbuster", "ffuf", "dalfox"):
            for h in hs:
                out += ["-H", h]
        elif tool == "nikto":
            if self.cookie:
                out += ["-C", self.cookie]
        elif tool in ("sqlmap", "commix"):
            if self.cookie:
                out += ["--cookie", self.cookie]
        return out


# ---------------------------------------------------------------- parsers

def parse_nuclei(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    count = 0
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = o.get("info", {}) or {}
        cls = info.get("classification", {}) or {}
        cve = cls.get("cve-id") or []
        cve = cve if isinstance(cve, list) else [cve]
        cve = [c for c in cve if c]
        ref = info.get("reference") or []
        if isinstance(ref, str):
            ref = [ref]
        ref = "; ".join(str(r) for r in ref[:5])
        title = info.get("name") or o.get("template-id") or "nuclei finding"
        if cve:
            title = f"{title} [{'/'.join(cve)}]"
        sc.add("nuclei", info.get("severity", "info"), title,
               o.get("matched-at") or o.get("host", ""),
               info.get("description", ""), ref)
        count += 1
    sc.step("nuclei results", "ran" if count else "empty", f"{count} finding(s)")


def parse_nmap(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        sc.step("nmap results", "error", "invalid XML")
        return
    ports = 0
    for port in root.findall(".//port"):
        st = port.find("state")
        if st is None or st.get("state") != "open":
            continue
        ports += 1
        svc = port.find("service")
        if svc is None:
            svc = ET.Element("service")
        name = svc.get("name", "?")
        prod = svc.get("product", "")
        ver = svc.get("version", "")
        pid = port.get("portid")
        proto = port.get("protocol")
        sc.add("nmap", "info", f"Open port {pid}/{proto} ({name})",
               sc.host, f"{prod} {ver}".strip())
        for script in port.findall("script"):
            handle_nmap_script(sc, script)
    for script in root.findall(".//hostscript/script"):
        handle_nmap_script(sc, script)
    sc.step("nmap", "ran", f"{ports} open port(s)")


def handle_nmap_script(sc: Scanner, script: ET.Element) -> None:
    out = script.get("output", "")
    sid = script.get("id", "script")
    sev = "high" if re.search(r"VULNERABLE|CVE-\d{4}-\d+", out, re.I) else "low"
    sc.add("nmap-script", sev, f"nmap: {sid}", sc.host, out[:1500])


def parse_httpx(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(errors="replace").splitlines():
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = o.get("url", sc.url)
        tech = o.get("tech") or []
        server = o.get("webserver") or o.get("server")
        title = o.get("title")
        status = o.get("status_code")
        if tech:
            sc.add("httpx", "info", "Technology detected",
                   url, ", ".join(tech) if isinstance(tech, list) else str(tech))
        if server:
            sc.add("httpx", "info", f"Server: {server}", url)
        if title:
            sc.add("httpx", "info", f"Page title: {title}", url, f"HTTP {status}")
        analyze_headers(sc, url, o)


def analyze_headers(sc: Scanner, url: str, o: dict) -> None:
    hdrs = {k.lower(): v for k, v in (o.get("header") or {}).items()}
    is_https = url.startswith("https://")
    checks = [
        ("content-security-policy", "low", "Missing Content-Security-Policy header"),
        ("x-content-type-options", "low", "Missing X-Content-Type-Options header"),
        ("x-frame-options", "low", "Missing X-Frame-Options header (clickjacking)"),
        ("referrer-policy", "info", "Missing Referrer-Policy header"),
        ("permissions-policy", "info", "Missing Permissions-Policy header"),
    ]
    if is_https:
        checks.insert(0, ("strict-transport-security", "low",
                          "Missing Strict-Transport-Security header"))
    for name, sev, msg in checks:
        if name not in hdrs:
            sc.add("headers", sev, msg, url)
    acao = hdrs.get("access-control-allow-origin", "")
    if acao.strip() == "*":
        sc.add("headers", "low", "CORS: Access-Control-Allow-Origin is wildcard",
               url)
    server = hdrs.get("server", "")
    if re.search(r"\d+\.\d+", server):
        sc.add("headers", "info", f"Server banner discloses version: {server}",
               url)
    powered = hdrs.get("x-powered-by", "")
    if powered:
        sc.add("headers", "info", f"X-Powered-By discloses stack: {powered}", url)


def parse_whatweb(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(errors="replace") or "[]")
    except json.JSONDecodeError:
        sc.step("whatweb results", "error", "invalid JSON")
        return
    if isinstance(data, dict):
        data = [data]
    n = 0
    for entry in data:
        target = entry.get("target", sc.url)
        plugins = entry.get("plugins", {}) or {}
        if plugins:
            sc.add("whatweb", "info",
                   "Web stack: " + ", ".join(sorted(plugins)[:15]),
                   target, ", ".join(sorted(plugins)))
            n += 1
    sc.step("whatweb", "ran" if n else "empty", f"{n} tech fingerprint(s)")


def parse_wafw00f(sc: Scanner, text: str) -> None:
    m = re.search(r"is behind (.+?)(?:\.|$)", text, re.I)
    if m:
        sc.add("wafw00f", "info", f"WAF detected: {m.group(1).strip()}", sc.url)
    else:
        sc.add("wafw00f", "info", "No WAF detected fingerprint", sc.url)


def parse_naabu(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    seen = set()
    for line in path.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.search(r":(\d+)$", line)
        if m:
            seen.add(int(m.group(1)))
    sc.ports_found = sorted(seen)
    sc.step("naabu", "ran", f"{len(seen)} open port(s)")


def parse_nikto(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    n = 0
    for line in path.read_text(errors="replace").splitlines():
        if not line.startswith("+"):
            continue
        body = line[1:].strip()
        if not body or body.startswith(("Target", "Server", "Start Time",
                                        "End Time", "host(s) tested",
                                        "SSL Info", "No CGI", "-")):
            continue
        if re.search(r"CVE-\d{4}-\d+|OSVDB", body, re.I):
            sev = "medium"
        else:
            sev = "low"
        sc.add("nikto", sev, "nikto: " + body[:180], sc.url, body)
        n += 1
    sc.step("nikto", "ran" if n else "empty", f"{n} item(s)")


def parse_sslyze(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(errors="replace") or "{}")
    except json.JSONDecodeError:
        sc.step("sslyze results", "error", "invalid JSON")
        return

    n = 0

    def walk(obj):
        nonlocal n
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k.startswith("is_vulnerable_to_") and v is True:
                    sc.add("sslyze", "high",
                           "TLS vulnerability: " + k.replace("is_vulnerable_to_", "")
                           .replace("_", " "), sc.host)
                    n += 1
                if k.endswith("_cipher_suites") and isinstance(v, dict):
                    accepted = v.get("accepted_cipher_suites") or []
                    if accepted and ("ssl_2" in k or "ssl_3" in k):
                        proto = k.replace("_cipher_suites", "").upper()
                        sc.add("sslyze", "high" if "2_0" in k else "medium",
                               f"Deprecated TLS protocol accepted: {proto}",
                               sc.host)
                        n += 1
                walk(v)
        elif isinstance(obj, list):
            for item in obj:
                walk(item)

    walk(data)
    sc.step("sslyze", "ran", f"{n} TLS issue(s)")


def parse_dalfox(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    raw = path.read_text(errors="replace").strip()
    n = 0
    try:
        data = json.loads(raw) if raw else []
        if isinstance(data, dict):
            data = [data]
        for o in data if isinstance(data, list) else []:
            if not isinstance(o, dict):
                continue
            typ = str(o.get("type", "")).upper()
            sev = "high" if typ in ("V", "R") else "medium"
            sc.add("dalfox", sev, "XSS (dalfox)",
                   o.get("data", sc.url),
                   f"type={typ} inject={o.get('inject_type','')} "
                   f"payload={o.get('payload','')}")
            n += 1
    except json.JSONDecodeError:
        for line in raw.splitlines():
            if re.search(r"\bXSS\b|\[V\]|VULN", line, re.I):
                sc.add("dalfox", "high", "XSS (dalfox)", sc.url, line[:300])
                n += 1
    sc.step("dalfox", "ran" if n else "empty", f"{n} XSS finding(s)")


def parse_sqlmap(sc: Scanner, outdir: Path) -> None:
    if not outdir.exists():
        sc.step("sqlmap", "empty", "no output dir")
        return
    n = 0
    for path in outdir.rglob("log"):
        txt = path.read_text(errors="replace")
        if re.search(r"is vulnerable|injectable|Parameter.*is vulnerable", txt, re.I):
            sc.add("sqlmap", "critical", "SQL injection confirmed", sc.url,
                   txt[-1200:])
            n += 1
    sc.step("sqlmap", "ran" if n else "empty", f"{n} injection(s)")


def parse_ferox(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    n = 0
    for line in path.read_text(errors="replace").splitlines():
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        if o.get("type") != "response":
            continue
        url = o.get("url", "")
        status = o.get("status", "")
        if url:
            sc.add("feroxbuster", "info", f"Discovered resource (HTTP {status})",
                   url)
            n += 1
            if n >= 300:
                break
    sc.step("feroxbuster", "ran" if n else "empty", f"{n} path(s)")


# ---------------------------------------------------------------- SAST parsers

def parse_semgrep(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(errors="replace") or "{}")
    except json.JSONDecodeError:
        sc.step("semgrep results", "error", "invalid JSON")
        return
    n = 0
    for r in data.get("results", []):
        extra = r.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        sev = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(
            (extra.get("severity") or "").upper(), "medium")
        cwe = meta.get("cwe") or meta.get("cwe2022-top25") or ""
        if isinstance(cwe, list):
            cwe = ", ".join(map(str, cwe))
        loc = f"{r.get('path','')}:{r.get('start',{}).get('line','')}"
        sc.add("semgrep", sev, r.get("check_id", "semgrep finding"), loc,
               extra.get("message", ""), str(cwe))
        n += 1
    sc.step("semgrep", "ran" if n else "empty", f"{n} code issue(s)")


def parse_npm_audit(sc: Scanner, text: str) -> None:
    try:
        data = json.loads(text) if text.strip() else {}
    except json.JSONDecodeError:
        sc.step("npm audit", "error", "invalid JSON")
        return
    if data.get("error"):
        err = data["error"]
        sc.step("npm audit", "error",
                f"{err.get('code','')}: {err.get('summary','')}")
        return
    vulns = data.get("vulnerabilities", {}) or {}
    n = 0
    for name, v in vulns.items():
        sev = v.get("severity", "medium")
        via = v.get("via", [])
        titles = []
        for item in via if isinstance(via, list) else []:
            titles.append(item.get("title", "") if isinstance(item, dict) else str(item))
        sc.add("npm-audit", sev, f"Vulnerable dependency: {name}",
               name, "; ".join(t for t in titles if t)[:800],
               f"range={v.get('range','')}")
        n += 1
    sc.step("npm audit", "ran" if n else "empty", f"{n} vulnerable package(s)")


def parse_eslint(sc: Scanner, text: str) -> None:
    try:
        data = json.loads(text) if text.strip() else []
    except json.JSONDecodeError:
        sc.step("eslint", "error", "invalid JSON")
        return
    if isinstance(data, dict):
        data = [data]
    n = 0
    for res in data:
        fpath = res.get("filePath", "")
        for m in res.get("messages", []) or []:
            rule = m.get("ruleId") or "eslint"
            sev = "medium" if m.get("severity") == 2 else "low"
            if "security/" in rule:
                sev = "medium"
            loc = f"{fpath}:{m.get('line','')}"
            sc.add("eslint", sev, f"ESLint {rule}", loc, m.get("message", ""))
            n += 1
    sc.step("eslint", "ran" if n else "empty", f"{n} lint issue(s)")


def parse_gitleaks(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(errors="replace") or "[]")
    except json.JSONDecodeError:
        sc.step("gitleaks results", "error", "invalid JSON")
        return
    if isinstance(data, dict):
        data = [data]
    n = 0
    for f in data:
        loc = f"{f.get('File','')}:{f.get('StartLine','')}"
        sc.add("gitleaks", "high", f"Secret detected: {f.get('RuleID','secret')}",
               loc, f.get("Description", "") + " (value redacted)")
        n += 1
    sc.step("gitleaks", "ran" if n else "empty", f"{n} secret(s)")


def parse_osv(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(errors="replace") or "{}")
    except json.JSONDecodeError:
        sc.step("osv-scanner results", "error", "invalid JSON")
        return
    n = 0
    for res in data.get("results", []) or []:
        for pkg in res.get("packages", []) or []:
            p = pkg.get("package", {}) or {}
            name = p.get("name", "?")
            ver = p.get("version", "")
            for v in pkg.get("vulnerabilities", []) or []:
                ds = v.get("database_specific", {}) or {}
                s = str(ds.get("severity", "")).upper()
                sev = {"CRITICAL": "critical", "HIGH": "high",
                       "MODERATE": "medium", "MEDIUM": "medium",
                       "LOW": "low"}.get(s, "high")
                vid = v.get("id", "OSV")
                sc.add("osv", sev, f"{vid}: {name}@{ver}", name,
                       (v.get("summary") or v.get("details") or "")[:800], vid)
                n += 1
    sc.step("osv-scanner", "ran" if n else "empty",
            f"{n} vulnerable package(s)")


def parse_pip_audit(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(errors="replace") or "{}")
    except json.JSONDecodeError:
        sc.step("pip-audit results", "error", "invalid JSON")
        return
    if isinstance(data, list):
        data = {"dependencies": data}
    n = 0
    for dep in data.get("dependencies", []) or []:
        name = f"{dep.get('name','?')}@{dep.get('version','')}"
        for v in dep.get("vulns", []) or []:
            fix = ", ".join(v.get("fix_versions", []) or [])
            sc.add("pip-audit", "high", f"{v.get('id','PYSEC')}: {name}",
                   dep.get("name", ""),
                   f"{v.get('description','')[:600]}"
                   + (f" (fix: {fix})" if fix else ""))
            n += 1
    sc.step("pip-audit", "ran" if n else "empty",
            f"{n} vulnerable package(s)")


def parse_bandit(sc: Scanner, path: Path) -> None:
    if not path.exists():
        return
    try:
        data = json.loads(path.read_text(errors="replace") or "{}")
    except json.JSONDecodeError:
        sc.step("bandit results", "error", "invalid JSON")
        return
    n = 0
    for r in data.get("results", []):
        sev = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(
            r.get("issue_severity", ""), "low")
        loc = f"{r.get('filename','')}:{r.get('line_number','')}"
        sc.add("bandit", sev, f"{r.get('test_id','')} {r.get('test_name','')}",
               loc, r.get("issue_text", ""))
        n += 1
    sc.step("bandit", "ran" if n else "empty", f"{n} code issue(s)")


# ---------------------------------------------------------------- builtin code scan

PATTERNS = [
    (r"\beval\s*\(", "high", "Dangerous eval() usage"),
    (r"new\s+Function\s*\(", "medium", "Dynamic code via new Function()"),
    (r"document\.write\s*\(", "medium", "document.write() (DOM XSS risk)"),
    (r"\.innerHTML\s*=", "medium", "innerHTML assignment (DOM XSS risk)"),
    (r"dangerouslySetInnerHTML", "medium", "React dangerouslySetInnerHTML"),
    (r"\bv-html\b", "medium", "Vue v-html (DOM XSS risk)"),
    (r"child_process", "medium", "Node child_process usage"),
    (r"\bexec(Sync)?\s*\(", "high", "Command execution (exec/execSync)"),
    (r"subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True", "high",
     "Python subprocess with shell=True"),
    (r"pickle\.loads?\s*\(", "high", "Unsafe pickle deserialization"),
    (r"yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)", "high",
     "Unsafe yaml.load()"),
    (r"verify\s*=\s*False", "medium", "TLS verification disabled"),
    (r"md5\s*\(|sha1\s*\(", "low", "Weak hash algorithm (MD5/SHA1)"),
    (r"localStorage\.(setItem|getItem)", "low",
     "Sensitive data in localStorage?"),
    (r"target\s*=\s*[\"']_blank[\"'](?![^>]*rel)", "low",
     "target=_blank without rel=noopener"),
    (r"(?i)(api[_-]?key|secret|passwd|password|token|private[_-]?key)"
     r"\s*[:=]\s*[\"'][A-Za-z0-9_\-]{12,}[\"']", "high",
     "Possible hardcoded secret (value redacted)"),
    (r"(?i)http://[a-z0-9.\-]+\.[a-z]{2,}", "low",
     "Plaintext http:// endpoint"),
    (r"(?i)(SELECT|INSERT|UPDATE|DELETE)\b[^;]{0,120}\+\s*"
     r"(req|request|params|input|argv)", "medium",
     "Possible SQL string concatenation"),
]


def builtin_code_scan(sc: Scanner, root: Path) -> None:
    nfiles = 0
    hits = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            p = Path(dirpath) / fn
            ext = p.suffix.lower()
            if ext in IMAGE_EXTS or ext not in CODE_EXTS and ext not in {".env", ".txt", ".yml", ".yaml", ".json", ".ini", ".conf"}:
                continue
            try:
                if p.stat().st_size > 2_000_000:
                    continue
                text = p.read_text(errors="ignore")
            except OSError:
                continue
            if ext not in CODE_EXTS:
                continue
            nfiles += 1
            for lineno, line in enumerate(text.splitlines(), 1):
                for pat, sev, msg in PATTERNS:
                    if re.search(pat, line):
                        snippet = line.strip()[:200]
                        snippet = re.sub(
                            r"([\"'])([A-Za-z0-9_\-]{12,})\1", r"\1<redacted>\1",
                            snippet)
                        loc = f"{p.relative_to(root)}:{lineno}"
                        sc.add("builtin-sast", sev, msg, loc, snippet)
                        hits += 1
    sc.step("builtin-sast", "ran", f"{hits} hit(s) in {nfiles} file(s)")


# ---------------------------------------------------------------- auth / session

DEFAULT_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")


def _cookie_header(cookies: list[dict]) -> str:
    parts = []
    for c in cookies or []:
        name, val = c.get("name"), c.get("value")
        if name and val is not None:
            parts.append(f"{name}={val}")
    return "; ".join(parts)


def _session_payload(sc: "Scanner", method: str, cookies: list[dict],
                     headers: dict | None = None, local: dict | None = None,
                     sstorage: dict | None = None) -> dict:
    return {
        "url": sc.url or sc.target,
        "login_url": sc.args.login_url or "",
        "created_at": now_iso(),
        "method": method,
        "cookies": cookies,
        "cookie_header": _cookie_header(cookies),
        "headers": headers or {},
        "local_storage": local or {},
        "session_storage": sstorage or {},
    }


def _apply_session(sc: "Scanner", payload: dict) -> None:
    cookies = payload.get("cookies") or []
    ch = payload.get("cookie_header") or _cookie_header(cookies)
    if ch:
        sc.cookie = ch
    for k, v in (payload.get("headers") or {}).items():
        if k.lower() != "cookie":
            sc.headers.append(f"{k}: {v}")
    # reuse a JWT / token found in browser storage as a bearer header
    token = None
    for store in (payload.get("local_storage") or {},
                  payload.get("session_storage") or {}):
        for k, v in store.items():
            if isinstance(v, str) and len(v) > 20 and (
                    v.startswith("eyJ") or "token" in k.lower()):
                token = v
                break
        if token:
            break
    if token and not any(h.lower().startswith("authorization:")
                         for h in sc.headers):
        sc.headers.append(f"Authorization: Bearer {token}")


def save_session(sc: "Scanner", payload: dict, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2))
    # Netscape cookies.txt so curl/Burp/other tools can reuse it
    lines = ["# Netscape HTTP Cookie File",
             "# generated by VERTEX"]
    for c in payload.get("cookies", []) or []:
        dom = c.get("domain") or sc.host
        flag = "TRUE" if str(dom).startswith(".") else "FALSE"
        pth = c.get("path") or "/"
        secure = "TRUE" if c.get("secure") else "FALSE"
        exp = c.get("expiry", c.get("expires", 0))
        try:
            exp = int(exp)
        except (TypeError, ValueError):
            exp = 0
        if exp < 0:
            exp = 0
        lines.append("\t".join([str(dom), flag, pth, secure, str(exp),
                                c.get("name", ""), c.get("value", "")]))
    (sc.raw / "cookies.txt").write_text("\n".join(lines) + "\n")
    return path


def load_session(sc: "Scanner", path: str | Path) -> bool:
    p = Path(path).expanduser()
    if not p.exists():
        sc.step("session", "error", f"not found: {p}")
        return False
    try:
        data = json.loads(p.read_text())
    except json.JSONDecodeError:
        sc.step("session", "error", f"invalid JSON: {p}")
        return False
    if isinstance(data, list):
        data = {"cookies": data}
    _apply_session(sc, data)
    n = len(data.get("cookies", []) or [])
    sc.step("session", "ran" if n else "empty",
            f"loaded {n} cookie(s) from {p}")
    return n > 0


def resolve_credentials(args: argparse.Namespace) -> tuple[str, str]:
    user = args.login_user or os.environ.get("VAPT_USER", "")
    pw = args.login_pass
    if not pw and args.login_pass_env:
        pw = os.environ.get(args.login_pass_env, "")
    if not pw:
        pw = os.environ.get("VAPT_PASS", "")
    if user and not pw and sys.stdin.isatty():
        try:
            pw = getpass.getpass(f"Password for {user}: ")
        except (EOFError, KeyboardInterrupt):
            pw = ""
    return user, pw or ""


def form_login(sc: "Scanner", user: str, pw: str) -> bool:
    a = sc.args
    try:
        import requests
        from bs4 import BeautifulSoup
    except Exception as e:  # noqa: BLE001
        sc.step("login-form", "missing", f"requests/bs4 unavailable: {e}")
        return False
    verify = not a.insecure
    if not verify:
        try:
            import urllib3
            urllib3.disable_warnings()
        except Exception:
            pass
    s = requests.Session()
    s.headers.update({"User-Agent": DEFAULT_UA})
    for h in sc.headers:
        if ":" in h:
            k, v = h.split(":", 1)
            s.headers[k.strip()] = v.strip()
    try:
        pre = s.get(a.login_url, timeout=25, verify=verify,
                    allow_redirects=True)
    except Exception as e:  # noqa: BLE001
        sc.step("login-form", "error", f"GET login page failed: {e}")
        return False
    soup = BeautifulSoup(pre.text, "html.parser")
    form = next((f for f in soup.find_all("form")
                 if f.find("input", {"type": "password"})), None)
    if form is None:
        sc.step("login-form", "skipped",
                "no <form> with password (JS/API login -> try browser)")
        return False

    action = urljoin(a.login_url, form.get("action") or a.login_url)
    method = (form.get("method") or "post").lower()
    data: dict[str, str] = {}
    for inp in form.find_all(["input", "textarea", "select"]):
        name = inp.get("name")
        if not name:
            continue
        t = (inp.get("type") or "").lower()
        if t in ("submit", "button", "image", "reset", "file"):
            continue
        if t in ("checkbox", "radio") and not inp.has_attr("checked"):
            continue
        if inp.name == "select":
            opt = inp.find("option", selected=True) or inp.find("option")
            data[name] = opt.get("value", "") if opt else ""
        else:
            data[name] = inp.get("value", "")

    pass_field = a.pass_field
    if not pass_field or pass_field not in data:
        for inp in form.find_all("input"):
            if (inp.get("type") or "").lower() == "password" and inp.get("name"):
                pass_field = inp.get("name")
                break
    user_field = a.user_field
    if not user_field or user_field not in data:
        cand = None
        for inp in form.find_all("input"):
            t = (inp.get("type") or "").lower()
            if t in ("password", "hidden", "submit", "button",
                     "checkbox", "radio"):
                continue
            nm = inp.get("name") or ""
            if t == "email" or re.search(r"(email|user|login|ident|account)",
                                         nm, re.I):
                cand = nm
                break
        if not cand:
            for inp in form.find_all("input"):
                if (inp.get("type") or "text").lower() in ("text", "email",
                                                           "tel") and inp.get("name"):
                    cand = inp.get("name")
                    break
        user_field = cand
    if not user_field or not pass_field:
        sc.step("login-form", "error",
                f"could not identify fields (user={user_field}, "
                f"pass={pass_field}); use --user-field/--pass-field")
        return False

    data[user_field] = user
    data[pass_field] = pw
    for ef in (a.extra_field or []):
        if "=" in ef:
            k, v = ef.split("=", 1)
            data[k] = v

    red = {k: ("***REDACTED***" if k == pass_field else v)
           for k, v in data.items()}
    (sc.logs / "login_form_request.txt").write_text(
        f"{method.upper()} {action}\n"
        f"user_field={user_field}  pass_field={pass_field}\n\n"
        + "\n".join(f"{k}: {v}" for k, v in red.items()))

    pre_names = {c.name for c in s.cookies}
    try:
        if method == "get":
            resp = s.get(action, params=data, timeout=30, verify=verify,
                         allow_redirects=True)
        else:
            resp = s.post(action, data=data, timeout=30, verify=verify,
                          allow_redirects=True)
    except Exception as e:  # noqa: BLE001
        sc.step("login-form", "error", f"submit failed: {e}")
        return False

    new = [c for c in s.cookies if c.name not in pre_names]
    ok, reason = False, ""
    if a.login_success_regex and re.search(a.login_success_regex, resp.text):
        ok, reason = True, "success-regex matched"
    elif a.login_success_url and a.login_success_url in resp.url:
        ok, reason = True, "success-url matched"
    elif new:
        ok, reason = True, f"{len(new)} new cookie(s)"
    elif resp.url != a.login_url and not BeautifulSoup(
            resp.text, "html.parser").find("input", {"type": "password"}):
        ok, reason = True, "redirected off login, password field gone"

    cookies = [{"name": c.name, "value": c.value, "domain": c.domain,
                "path": c.path, "secure": c.secure, "expires": c.expires}
               for c in s.cookies]
    payload = _session_payload(sc, "form", cookies,
                               {"User-Agent": s.headers.get("User-Agent", DEFAULT_UA)})
    path = save_session(sc, payload,
                        a.session_file or (sc.raw / "session.json"))
    if not ok:
        sc.step("login-form", "error",
                f"login likely failed (final url={resp.url}); saved anyway -> {path}")
        return False
    _apply_session(sc, payload)
    sc.step("login-form", "ran",
            f"{reason}; {len(cookies)} cookie(s) -> {path}")
    return True


def browser_login(sc: "Scanner", user: str, pw: str) -> bool:
    a = sc.args
    try:
        from selenium import webdriver
        from selenium.webdriver.common.by import By
        from selenium.webdriver.chrome.options import Options as CO
        from selenium.webdriver.chrome.service import Service as CS
        from selenium.webdriver.firefox.options import Options as FO
        from selenium.webdriver.firefox.service import Service as FS
        from selenium.webdriver.support.ui import WebDriverWait
    except Exception as e:  # noqa: BLE001
        sc.step("login-browser", "missing", f"selenium unavailable: {e}")
        return False

    driver = None
    try:
        if a.browser == "firefox":
            o = FO()
            if not a.no_headless:
                o.add_argument("-headless")
            driver = webdriver.Firefox(
                service=FS(a.driver_path or "/usr/bin/geckodriver"), options=o)
        else:
            o = CO()
            if not a.no_headless:
                o.add_argument("--headless=new")
            o.add_argument("--no-sandbox")
            o.add_argument("--disable-dev-shm-usage")
            o.add_argument("--window-size=1280,900")
            for b in ("/usr/bin/chromium", "/usr/bin/chromium-browser",
                      "/usr/bin/google-chrome"):
                if Path(b).exists():
                    o.binary_location = b
                    break
            driver = webdriver.Chrome(
                service=CS(a.driver_path or "/usr/bin/chromedriver"), options=o)
    except Exception as e:  # noqa: BLE001
        sc.step("login-browser", "error", f"driver error: {e}")
        return False

    try:
        driver.set_page_load_timeout(60)
        driver.get(a.login_url)
        WebDriverWait(driver, 30).until(
            lambda d: d.find_elements(By.CSS_SELECTOR, "input[type=password]"))

        uf, pf = a.user_field, a.pass_field
        user_el = pass_el = None
        ucands = ([f'input[name="{uf}"]', f'#{uf}'] if uf else []) + [
            "input[type=email]", "input[autocomplete=email]",
            'input[name="email"]', 'input[name="username"]',
            'input[name="user"]', 'input[name="login"]',
            "input[id*=email i]", "input[id*=user i]"]
        for sel in ucands:
            els = driver.find_elements(By.CSS_SELECTOR, sel)
            if els:
                user_el = els[0]
                break
        if user_el is None:
            for el in driver.find_elements(By.CSS_SELECTOR, "input"):
                if (el.get_attribute("type") or "text").lower() in (
                        "text", "email", "tel"):
                    user_el = el
                    break
        pcands = ([f'input[name="{pf}"]', f'#{pf}'] if pf else []) + [
            "input[type=password]", 'input[name="password"]',
            "input[id*=password i]"]
        for sel in pcands:
            els = driver.find_elements(By.CSS_SELECTOR, sel)
            if els:
                pass_el = els[0]
                break
        if user_el is None or pass_el is None:
            sc.step("login-browser", "error",
                    "could not locate user/password inputs")
            return False

        user_el.clear()
        user_el.send_keys(user)
        pass_el.clear()
        pass_el.send_keys(pw)
        for ef in (a.extra_field or []):
            if "=" in ef:
                k, v = ef.split("=", 1)
                try:
                    el = driver.find_element(By.CSS_SELECTOR,
                                             f'input[name="{k}"]')
                    el.clear()
                    el.send_keys(v)
                except Exception:  # noqa: BLE001
                    pass

        clicked = False
        for sel in ["button[type=submit]", "input[type=submit]", "button"]:
            for el in driver.find_elements(By.CSS_SELECTOR, sel):
                try:
                    el.click()
                    clicked = True
                    break
                except Exception:  # noqa: BLE001
                    continue
            if clicked:
                break
        if not clicked:
            try:
                pass_el.submit()
            except Exception:  # noqa: BLE001
                pass

        if a.no_headless:
            print("    [browser] visible mode: solve any challenge now...")
        time.sleep(max(1.0, a.browser_wait))
        try:
            WebDriverWait(driver, 20).until(
                lambda d: "login" not in d.current_url.lower()
                or len(d.get_cookies()) > 0)
        except Exception:  # noqa: BLE001
            pass

        cookies = driver.get_cookies()
        local = driver.execute_script(
            "return Object.fromEntries(Object.entries(window.localStorage||{}))") or {}
        sstor = driver.execute_script(
            "return Object.fromEntries(Object.entries(window.sessionStorage||{}))") or {}
        ua = driver.execute_script("return navigator.userAgent")
        payload = _session_payload(sc, "browser", cookies, {"User-Agent": ua},
                                   local, sstor)
        path = save_session(sc, payload,
                            a.session_file or (sc.raw / "session.json"))
        _apply_session(sc, payload)
        if not cookies:
            sc.step("login-browser", "error",
                    f"no cookies captured -> {path}")
            return False
        sc.step("login-browser", "ran",
                f"{len(cookies)} cookie(s), {len(local)} storage key(s) -> {path}")
        return True
    except Exception as e:  # noqa: BLE001
        sc.step("login-browser", "error", str(e)[:200])
        return False
    finally:
        try:
            driver.quit()
        except Exception:  # noqa: BLE001
            pass


def perform_login(sc: "Scanner") -> bool:
    a = sc.args
    if not a.login_url:
        sc.step("login", "error", "--login-url is required to log in")
        return False
    user, pw = resolve_credentials(a)
    if not user or not pw:
        sc.step("login", "error",
                "missing credentials: use --login-user/--login-pass or "
                "VAPT_USER/VAPT_PASS")
        return False
    info(f"Authenticating as {col(user, C.BOLD, C.WHITE)} "
         f"(method={a.login_method})")
    if a.login_method in ("form", "auto"):
        if form_login(sc, user, pw):
            return True
        if a.login_method == "form":
            return False
        print("    [i] form login failed; falling back to browser")
    return browser_login(sc, user, pw)


# ---------------------------------------------------------------- web pipeline

def scan_web(sc: Scanner) -> None:
    a = sc.args
    host = sc.host
    url = sc.url
    info(f"Target: {col(url, C.BOLD, C.WHITE)}  (host={host})")
    authorized = a.authorized or sc.dry
    if not authorized:
        warn("Refusing to scan: pass --authorized to confirm you have "
             "written permission for this target.")
        print()
        sys.exit(2)

    # --- session / authentication (before any scanning) -------------------
    if a.use_session:
        load_session(sc, a.use_session)
    if a.login_url:
        ok = perform_login(sc)
        if not ok and not a.allow_anon:
            warn("Authentication failed; aborting so you don't scan "
                 "unauthenticated. Re-run with --allow-anon to continue "
                 "anyway, or fix credentials/fields.")
            print()
            sys.exit(3)
    if sc.cookie:
        shown = sc.cookie if len(sc.cookie) <= 40 else sc.cookie[:40] + "..."
        print(col(f"  [*] Using session cookie(s): {shown}", C.CYAN))

    if a.login_only:
        sc.step("login-only", "ran",
                "session captured; scan skipped (--login-only)")
        return

    # template refresh (best effort)
    if sc.have("nuclei") and not sc.dry:
        sc.run(["nuclei", "-update-templates", "-silent"], "00_nuclei_templates",
               timeout=180, show=False)

    domain = None if is_ip(host) else host

    # --- passive recon
    section("[1/8] Passive reconnaissance")
    if domain and sc.have("subfinder"):
        sc.run(["subfinder", "-d", domain, "-silent", "-o",
                str(sc.raw / "subdomains.txt")], "01_subfinder", timeout=300)
        subs = sc.raw / "subdomains.txt"
        if subs.exists():
            cnt = len([x for x in subs.read_text().splitlines() if x.strip()])
            sc.step("subfinder", "ran", f"{cnt} subdomain(s)")
            if cnt:
                sc.add("subfinder", "info", "Subdomains discovered", domain,
                       ", ".join(subs.read_text().splitlines()[:50]))
    else:
        sc.step("subfinder", "skipped", "IP target or tool missing")

    if sc.have("whatweb"):
        sc.run(["whatweb", "-a", "3", f"--log-json={sc.raw/'whatweb.json'}",
                url], "02_whatweb", timeout=180)
        parse_whatweb(sc, sc.raw / "whatweb.json")
    else:
        sc.step("whatweb", "missing", "whatweb not installed")

    if sc.have("wafw00f"):
        rc, out = sc.run(["wafw00f", url], "03_wafw00f", timeout=120)
        if not sc.dry:
            parse_wafw00f(sc, out)
    else:
        sc.step("wafw00f", "missing", "wafw00f not installed")

    # --- ports
    section("[2/8] Network / port enumeration")
    if sc.have("naabu"):
        sc.run(["naabu", "-host", host, "-top-ports", "1000", "-scan-type", "c",
                "-silent", "-o", str(sc.raw / "naabu.txt")], "04_naabu",
               timeout=600)
        parse_naabu(sc, sc.raw / "naabu.txt")
    else:
        sc.step("naabu", "missing", "naabu not installed (nmap will use top-ports)")

    if sc.have("nmap"):
        cmd = ["nmap", "-Pn", "-sT", "-sV", "-sC", "-T3", "--max-retries", "1",
               "--host-timeout", "600s", "-oX", str(sc.raw / "nmap.xml")]
        if sc.ports_found:
            ports = sorted(set(sc.ports_found) | {sc.port} if sc.port else set(sc.ports_found))
            cmd += ["-p", ",".join(str(p) for p in ports)]
        else:
            cmd += ["--top-ports", "1000"]
        if a.deep:
            cmd += ["--script", "vuln"]
        cmd.append(host)
        sc.run(cmd, "05_nmap", timeout=1500)
        parse_nmap(sc, sc.raw / "nmap.xml")
    else:
        sc.step("nmap", "missing", "nmap not installed")

    # --- http probe
    section("[3/8] HTTP fingerprint & security headers")
    if sc.have("httpx"):
        cmd = ["httpx", "-u", url, "-json", "-o", str(sc.raw / "httpx.jsonl"),
               "-silent", "-no-color", "-td", "-server", "-title",
               "-status-code", "-irh", "-timeout", "10", "-retries", "1"]
        cmd += sc.add_header_args("httpx")
        sc.run(cmd, "06_httpx", timeout=120)
        parse_httpx(sc, sc.raw / "httpx.jsonl")
    else:
        sc.step("httpx", "missing", "httpx not installed")

    # --- nuclei
    section("[4/8] Vulnerability & misconfiguration detection")
    if sc.have("nuclei"):
        cmd = ["nuclei", "-u", url, "-jsonl", "-o",
               str(sc.raw / "nuclei.jsonl"), "-silent", "-no-color",
               "-severity", "critical,high,medium,low,info",
               "-tags", "cve,exposure,misconfig,default-login,takeover,tech,ssl",
               "-rl", "60", "-timeout", "10", "-retries", "1"]
        cmd += sc.add_header_args("nuclei")
        if a.deep:
            cmd += ["-as"]
        sc.run(cmd, "07_nuclei", timeout=2400)
        parse_nuclei(sc, sc.raw / "nuclei.jsonl")
    else:
        sc.step("nuclei", "missing", "nuclei not installed")

    # --- nikto
    section("[5/8] Web server configuration review")
    if sc.have("nikto"):
        cmd = ["nikto", "-h", url, "-nointeractive", "-maxtime", "240",
               "-output", str(sc.raw / "nikto.txt"), "-Format", "txt"]
        cmd += sc.add_header_args("nikto")
        sc.run(cmd, "08_nikto", timeout=600)
        parse_nikto(sc, sc.raw / "nikto.txt")
    else:
        sc.step("nikto", "missing", "nikto not installed")

    # --- TLS
    section("[6/8] TLS / transport security")
    if sc.have("sslyze") and (sc.scheme == "https" or sc.port == 443):
        target = f"{host}:{sc.port or 443}"
        sc.run(["sslyze", "--regular", f"--json_out={sc.raw/'sslyze.json'}",
                target], "09_sslyze", timeout=300)
        parse_sslyze(sc, sc.raw / "sslyze.json")
    else:
        sc.step("sslyze", "skipped",
                "not https or sslyze missing")

    # --- deep only
    section("[7/8] Content discovery & injection testing (deep)")
    if a.deep:
        wl = None
        for cand in ("/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt",
                     "/usr/share/wordlists/dirb/common.txt"):
            if Path(cand).exists():
                wl = cand
                break
        if sc.have("feroxbuster") and wl:
            cmd = ["feroxbuster", "-u", url, "-w", wl, "-t", "25", "-d", "2",
                   "-q", "--json", "-o", str(sc.raw / "ferox.json"),
                   "--status-codes", "200,204,301,302,307,401,403",
                   "--timeout", "7", "--rate-limit", "60"]
            cmd += sc.add_header_args("feroxbuster")
            sc.run(cmd, "10_feroxbuster", timeout=1200)
            parse_ferox(sc, sc.raw / "ferox.json")
        else:
            sc.step("feroxbuster", "missing", "feroxbuster or wordlist missing")

        params = bool(urlparse(url).query)
        if params and sc.have("dalfox"):
            cmd = ["dalfox", "url", url, "--format", "json", "-o",
                   str(sc.raw / "dalfox.json"), "--silence", "--no-spinner"]
            cmd += sc.add_header_args("dalfox")
            sc.run(cmd, "11_dalfox", timeout=900)
            parse_dalfox(sc, sc.raw / "dalfox.json")
        else:
            sc.step("dalfox", "skipped", "no query params or tool missing")

        if params and sc.have("sqlmap"):
            cmd = ["sqlmap", "-u", url, "--batch", "--smart", "--level", "2",
                   "--risk", "1", f"--output-dir={sc.raw/'sqlmap'}",
                   "--flush-session"]
            cmd += sc.add_header_args("sqlmap")
            sc.run(cmd, "12_sqlmap", timeout=1800)
            parse_sqlmap(sc, sc.raw / "sqlmap")
        else:
            sc.step("sqlmap", "skipped", "no query params or tool missing")
    else:
        sc.step("content-discovery", "skipped", "use --deep to enable")


# ---------------------------------------------------------------- code pipeline

def scan_code(sc: Scanner) -> None:
    root = Path(sc.target).resolve()
    if not root.is_dir():
        print(f"[!] Not a directory: {root}")
        sys.exit(2)
    a = sc.args
    info(f"Source audit: {col(str(root), C.BOLD, C.WHITE)}")

    # dependency / supply chain
    section("[1/7] Dependency & supply-chain analysis")
    pkg = root / "package.json"
    if pkg.exists() and sc.have("npm"):
        rc, out = sc.run(["npm", "audit", "--json", "--audit-level=low"],
                         "sast_npm_audit", timeout=300, cwd=root)
        parse_npm_audit(sc, out)
    else:
        sc.step("npm audit", "skipped", "no package.json or npm")

    if (root / "requirements.txt").exists():
        if sc.have("pip-audit"):
            sc.run(["pip-audit", "-r", str(root / "requirements.txt"),
                    "--format", "json", "-o", str(sc.raw / "pip_audit.json")],
                   "sast_pip_audit", timeout=600)
            parse_pip_audit(sc, sc.raw / "pip_audit.json")
        else:
            sc.step("pip-audit", "missing", INSTALL_HINTS["pip-audit"])

    if sc.have("osv-scanner"):
        lock = root / "package-lock.json"
        if lock.exists():
            cmd = ["osv-scanner", "--lockfile", str(lock),
                   "--format", "json", "--output", str(sc.raw / "osv.json")]
        else:
            cmd = ["osv-scanner", "--format", "json", "-r", str(root),
                   "--output", str(sc.raw / "osv.json")]
        sc.run(cmd, "sast_osv", timeout=600)
        parse_osv(sc, sc.raw / "osv.json")

    # secrets
    section("[2/7] Secret detection")
    if sc.have("gitleaks"):
        sc.run(["gitleaks", "detect", "--source", str(root), "--no-git",
                "--report-format", "json", "--report-path",
                str(sc.raw / "gitleaks.json"), "--exit-code", "0"],
               "sast_gitleaks", timeout=600)
        parse_gitleaks(sc, sc.raw / "gitleaks.json")
    elif sc.have("trufflehog"):
        sc.run(["trufflehog", "filesystem", str(root), "--json", "--no-update"],
               "sast_trufflehog", timeout=600)
        sc.add("trufflehog", "info",
               "trufflehog ran - review logs/sast_trufflehog.log", str(root))
    else:
        sc.step("gitleaks", "missing", INSTALL_HINTS["gitleaks"])

    # semgrep
    section("[3/7] Static code analysis")
    if sc.have("semgrep"):
        configs = ["--config", "p/security-audit", "--config", "p/secrets"]
        if (root / "package.json").exists():
            configs += ["--config", "p/javascript", "--config", "p/typescript"]
        if any(root.rglob("*.py")):
            configs += ["--config", "p/python"]
        cmd = ["semgrep", "--json", "--quiet", "--no-git-ignore", *configs,
               "-o", str(sc.raw / "semgrep.json"), str(root)]
        for d in ("node_modules", "dist", "build", ".cache", "vendor",
                  ".venv", "venv"):
            cmd += ["--exclude", d]
        sc.run(cmd, "sast_semgrep", timeout=1800)
        parse_semgrep(sc, sc.raw / "semgrep.json")
    else:
        sc.step("semgrep", "missing", INSTALL_HINTS["semgrep"])

    # bandit
    section("[4/7] Python security analysis")
    pys = [p for p in root.rglob("*.py") if not any(s in p.parts for s in SKIP_DIRS)]
    if pys and sc.have("bandit"):
        sc.run(["bandit", "-r", str(root), "-f", "json", "-o",
                str(sc.raw / "bandit.json"), "-q"], "sast_bandit", timeout=900)
        parse_bandit(sc, sc.raw / "bandit.json")
    else:
        reason = "no python files" if not pys else INSTALL_HINTS["bandit"]
        sc.step("bandit", "skipped" if not pys else "missing", reason)

    # eslint security (JS)
    section("[5/7] JavaScript security lint")
    if (root / "package.json").exists() and (root / "node_modules").exists():
        rc, out = sc.run(["npx", "--no-install", "eslint", ".", "-f", "json"],
                         "sast_eslint", timeout=600, show=False, cwd=root)
        parse_eslint(sc, out)
    else:
        sc.step("eslint", "skipped", "no node_modules")

    # builtin
    section("[6/7] Built-in pattern scan")
    builtin_code_scan(sc, root)


# ---------------------------------------------------------------- reporting

def write_reports(sc: Scanner, mode: str) -> Path:
    sc.findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9),
                                     f["tool"], f["title"]))
    counts = {s: 0 for s in SEV_ORDER}
    for f in sc.findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    public = [{
        "severity": f["severity"],
        "category": category_for(f["tool"]),
        "title": redact(f["title"]),
        "target": f["target"],
        "detail": redact(f["detail"]),
        "reference": f["reference"],
        "found_at": f["found_at"],
    } for f in sc.findings]
    pub_steps = [{
        "name": redact(s["name"]), "status": s["status"],
        "note": redact(s["note"]), "ts": s["ts"],
    } for s in sc.steps]

    meta = {
        "framework": TOOL_NAME, "version": VERSION, "mode": mode,
        "target": sc.target, "resolved_url": sc.url, "host": sc.host,
        "generated_at": now_iso(), "findings_total": len(public),
        "severity_counts": counts, "steps": pub_steps,
    }
    (sc.reports / "report.json").write_text(
        json.dumps({**meta, "findings": public}, indent=2))

    # markdown
    md = [f"# {TOOL_NAME} Report - {sc.target}", "",
          f"- Mode: **{mode}**", f"- Resolved URL: `{sc.url or '-'}`",
          f"- Generated: {meta['generated_at']}",
          f"- Total findings: **{len(public)}**", "",
          "## Severity summary", "",
          "| Critical | High | Medium | Low | Info |",
          "|---|---|---|---|---|",
          f"| {counts['critical']} | {counts['high']} | {counts['medium']} | "
          f"{counts['low']} | {counts['info']} |", "",
          "## Findings", ""]
    for f in public:
        md.append(f"### [{f['severity'].upper()}] {f['title']}")
        md.append(f"- Category: {f['category']}  Target: `{f['target']}`")
        if f["detail"]:
            md.append(f"- Detail: {f['detail']}")
        if f["reference"]:
            md.append(f"- Reference: {f['reference']}")
        md.append("")
    (sc.reports / "report.md").write_text("\n".join(md))

    # html
    rows = []
    for f in public:
        color = SEV_COLORS.get(f["severity"], "#555")
        rows.append(
            "<tr>"
            f"<td><span class='sev' style='background:{color}'>"
            f"{html.escape(f['severity'].upper())}</span></td>"
            f"<td>{html.escape(f['category'])}</td>"
            f"<td>{html.escape(f['title'])}</td>"
            f"<td class='mono'>{html.escape(f['target'])}</td>"
            f"<td class='detail'>{html.escape(f['detail'])}</td>"
            "</tr>")
    steps_rows = "".join(
        f"<tr><td>{html.escape(s['name'])}</td><td>{html.escape(s['status'])}</td>"
        f"<td>{html.escape(s['note'])}</td></tr>" for s in pub_steps)
    cards = "".join(
        f"<div class='card' style='border-color:{SEV_COLORS[s]}'>"
        f"<div class='n'>{counts[s]}</div><div class='l'>{s.upper()}</div></div>"
        for s in ("critical", "high", "medium", "low", "info"))
    css = """
    :root{--bg:#0b0f14;--panel:#131a22;--line:#243040;--txt:#e6edf3;--mut:#8b98a9;--acc:#19c37d}
    *{box-sizing:border-box}
    body{font-family:ui-sans-serif,system-ui,Segoe UI,Roboto,sans-serif;margin:0;
         color:var(--txt);background:radial-gradient(1200px 500px at 20% -10%,#14283a 0,var(--bg) 60%)}
    .wrap{max-width:1180px;margin:0 auto;padding:32px 24px 64px}
    h1{margin:0;font-size:26px;letter-spacing:.5px}
    .sub{color:var(--mut);margin:6px 0 22px;font-size:13px}
    .badge{display:inline-block;font:700 11px/1 ui-monospace,monospace;color:#04110b;
           background:var(--acc);padding:6px 10px;border-radius:999px;margin-bottom:14px}
    .cards{display:flex;gap:12px;margin:18px 0 8px;flex-wrap:wrap}
    .card{flex:1;min-width:110px;border:1px solid var(--line);border-left-width:5px;
          border-radius:12px;padding:14px 16px;background:linear-gradient(180deg,#182230,#111821);text-align:center}
    .card .n{font-size:30px;font-weight:800;line-height:1}
    .card .l{color:var(--mut);font-size:11px;letter-spacing:1px;margin-top:6px}
    h2{margin:34px 0 10px;font-size:16px;letter-spacing:.4px;color:#c9d5e2}
    table{border-collapse:collapse;width:100%;background:var(--panel);border:1px solid var(--line);
          border-radius:12px;overflow:hidden;font-size:13px}
    th,td{border-bottom:1px solid var(--line);padding:9px 11px;text-align:left;vertical-align:top}
    tr:last-child td{border-bottom:0}
    th{background:#0f161e;color:var(--mut);font-size:11px;letter-spacing:.6px;text-transform:uppercase;
       position:sticky;top:0}
    tbody tr:hover{background:#18222e}
    .sev{color:#fff;padding:3px 9px;border-radius:7px;font-size:10px;font-weight:800;letter-spacing:.5px}
    .mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;word-break:break-all;color:#9fd3ff}
    .detail{max-width:520px;white-space:pre-wrap;font-size:12px;color:#c2ccd8}
    code{font-family:ui-monospace,monospace;color:#9fd3ff;background:#0f161e;padding:2px 6px;border-radius:6px}
    """
    doc = f"""<!doctype html><html><head><meta charset="utf-8">
<title>{TOOL_NAME} Report - {html.escape(sc.target)}</title><style>{css}</style></head>
<body><div class="wrap">
<div class="badge">{TOOL_NAME} REPORT</div>
<h1>{html.escape(sc.target)}</h1>
<div class="sub">mode={mode} &middot; resolved={html.escape(sc.url or '-')}
&middot; {meta['generated_at']}</div>
<div class="cards">{cards}</div>
<h2>Findings ({len(public)})</h2>
<table><thead><tr><th>Severity</th><th>Category</th><th>Title</th>
<th>Target</th><th>Detail</th></tr></thead><tbody>{''.join(rows)}
</tbody></table>
<h2>Module log</h2>
<table><thead><tr><th>Module</th><th>Status</th><th>Note</th></tr></thead>
<tbody>{steps_rows}</tbody></table>
<p class="sub">Raw scan output: <code>{html.escape(str(sc.raw))}</code></p>
</div></body></html>"""
    (sc.reports / "report.html").write_text(doc)
    return sc.reports / "report.html"


def print_summary(sc: Scanner) -> None:
    counts = {s: 0 for s in SEV_ORDER}
    for f in sc.findings:
        counts[f["severity"]] += 1
    print()
    print(rule("═", 68))
    print(col("  SCAN SUMMARY", C.BOLD, C.WHITE))
    print(rule("═", 68))
    for s in ("critical", "high", "medium", "low", "info"):
        print(f"  {badge(s)}  {counts[s]:>4}")
    print(rule())
    print(f"  {col('TOTAL', C.BOLD, C.WHITE):<22}{len(sc.findings):>4}")
    if sc.findings:
        print()
        print(col("  TOP FINDINGS", C.BOLD, C.WHITE))
        for f in sc.findings[:12]:
            print(f"  {badge(f['severity'])}  {redact(f['title'])[:80]}")
    print()
    print(col("  REPORTS", C.BOLD, C.WHITE))
    for name in ("report.html", "report.md", "report.json"):
        print(f"  {col('›', C.CYAN)} {sc.reports / name}")
    print(rule("═", 68))


# ---------------------------------------------------------------- main

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=TOOL_TAGLINE + " (authorized targets only).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__)
    sub = p.add_subparsers(dest="cmd")

    # tools commands
    tlist = sub.add_parser("tools", help="List known tools and availability")
    tlist.add_argument("--all", action="store_true", help="list all known tools")

    runp = sub.add_parser("run", help="Run a tool by name (passthrough args)")
    runp.add_argument("tool", help="tool/command name (e.g. nmap, nuclei, httpx)")
    runp.add_argument("tool_args", nargs=argparse.REMAINDER,
                      help="arguments passed through to the tool")

    p.add_argument("target", nargs="?", help="URL, host, IP, host:port, or local source directory")
    p.add_argument("--mode", choices=["auto", "web", "code"], default="auto")
    p.add_argument("--authorized", action="store_true",
                   help="required for web mode: confirm written authorization")
    p.add_argument("--deep", action="store_true",
                   help="enable aggressive checks (dir brute, sqlmap, dalfox, nmap vuln)")
    p.add_argument("--cookie", default="", help="session cookie for authenticated scans")
    p.add_argument("--header", action="append", default=[],
                   metavar="'Name: Value'", help="extra HTTP header (repeatable)")
    g = p.add_argument_group("authentication / session")
    g.add_argument("--login-url", metavar="URL",
                   help="login page URL; triggers automatic authentication")
    g.add_argument("--login-user", metavar="USER",
                   help="email/username (or set VAPT_USER)")
    g.add_argument("--login-pass", metavar="PASS",
                   help="password (prefer --login-pass-env or VAPT_PASS)")
    g.add_argument("--login-pass-env", metavar="VAR",
                   help="read password from this environment variable")
    g.add_argument("--user-field", metavar="NAME",
                   help="form field name for the email/user input")
    g.add_argument("--pass-field", metavar="NAME",
                   help="form field name for the password input")
    g.add_argument("--extra-field", action="append", default=[],
                   metavar="name=value",
                   help="extra form field (e.g. csrf token); repeatable")
    g.add_argument("--login-method", choices=["auto", "form", "browser"],
                   default="auto", help="login strategy (default: auto)")
    g.add_argument("--login-success-regex", metavar="REGEX",
                   help="body regex that indicates a successful login")
    g.add_argument("--login-success-url", metavar="SUBSTR",
                   help="final URL substring that indicates success")
    g.add_argument("--session-file", metavar="PATH",
                   help="where to save the captured session JSON")
    g.add_argument("--use-session", metavar="PATH",
                   help="load a previously saved session JSON (skips login)")
    g.add_argument("--browser", choices=["chromium", "firefox"],
                   default="chromium", help="browser for browser login")
    g.add_argument("--driver-path", metavar="PATH",
                   help="webdriver binary path (auto: /usr/bin/chromedriver)")
    g.add_argument("--no-headless", action="store_true",
                   help="show the browser (solve CAPTCHA/Cloudflare manually)")
    g.add_argument("--browser-wait", type=float, default=8.0, metavar="SEC",
                   help="wait after submit in browser mode (default 8)")
    g.add_argument("--insecure", action="store_true",
                   help="ignore TLS errors during form login")
    g.add_argument("--login-only", action="store_true",
                   help="authenticate, save the session, then stop")
    g.add_argument("--allow-anon", action="store_true",
                   help="continue unauthenticated if login fails")
    p.add_argument("--out", default="", help="output directory")
    p.add_argument("--dry-run", action="store_true", help="print commands only")
    p.add_argument("--verbose", "-v", action="store_true",
                   help="show raw commands while scanning")
    p.add_argument("--no-anim", action="store_true",
                   help="disable the startup animation")
    p.add_argument("--version", action="version", version=f"{TOOL_NAME} {VERSION}")
    return p


def cmd_tools(args: argparse.Namespace) -> int:
    # list known tool names used in pipeline
    tools = sorted(set(CATEGORY_MAP.keys()) | {"nmap", "httpx", "nuclei", "feroxbuster", "dalfox", "sqlmap"})
    print("Known tools (availability):")
    for t in tools:
        print(f"  {'+' if which(t) else '-'} {t}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    tool = args.tool
    tool_args = args.tool_args or []
    # strip leading '--' if provided
    if tool_args and tool_args[0] == "--":
        tool_args = tool_args[1:]
    exe = which(tool)
    if not exe:
        print(f"[!] Tool not found in PATH: {tool}")
        return 127
    cmd = [exe] + tool_args
    print(col("Running:", C.CYAN) + " " + sh(cmd))
    try:
        rc = subprocess.call(cmd)
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")
        return 130
    return rc


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        argv = interactive_menu()
        if not argv:
            return 0
    args = build_parser().parse_args(argv)

    # subcommands
    if getattr(args, "cmd", None) == "tools":
        return cmd_tools(args)
    if getattr(args, "cmd", None) == "run":
        return cmd_run(args)

    if not args.target:
        print("Error: target is required (or use 'tools'/'run' commands).")
        return 2

    banner(col(f"v{VERSION}  ·  {now_iso()}", C.GREY))
    print(col("  Authorized testing only. You are responsible for your scope.",
              C.YELLOW))
    animate_boot(getattr(args, "no_anim", False))
    print()

    exists = Path(args.target).is_dir()
    if args.mode == "auto":
        mode = "code" if exists else "web"
    else:
        mode = args.mode

    sc = Scanner(args.target, args)
    if mode == "web":
        if not sc.resolve():
            warn("Could not parse target.")
            return 2
        scan_web(sc)
        section("[8/8] Correlating findings & generating reports")
    else:
        scan_code(sc)
        section("[7/7] Correlating findings & generating reports")

    sc.step("report", "ran",
            f"{len(sc.findings)} finding(s) -> reports/")
    report = write_reports(sc, mode)
    print_summary(sc)
    ok(f"HTML report: {col(str(report), C.CYAN, C.BOLD)}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Interrupted.")
        sys.exit(130)
