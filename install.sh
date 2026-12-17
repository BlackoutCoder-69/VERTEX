#!/usr/bin/env bash
# VERTEX installer — installs optional Python deps, Go tools, system tools, and sets up 'vertex' command.
# Usage: ./install.sh [--apt] [--go] [--pip] [--templates] [--check]
#
#   (no flags)     install Python libs + Go tools + nuclei templates + setup 'vertex' command
#   --apt          also install distro packages (needs sudo / Debian-Ubuntu-Kali)
#   --go           install Go-based tools
#   --pip          install Python libraries
#   --templates    update nuclei templates
#   --check        only report which tools are present, install nothing
#
# After install, you can run: vertex --help (or ./vertex.py --help)
# Authorized testing only.

set -u

C_RESET=''; C_RED=''; C_GRN=''; C_YEL=''; C_CYN=''; C_BLD=''
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RESET=$'\033[0m'; C_RED=$'\033[31m'; C_GRN=$'\033[32m'
  C_YEL=$'\033[33m'; C_CYN=$'\033[36m'; C_BLD=$'\033[1m'
fi

say()  { printf '%s\n' "$*"; }
ok()   { printf '%s[+]%s %s\n' "$C_GRN" "$C_RESET" "$*"; }
warn() { printf '%s[!]%s %s\n' "$C_YEL" "$C_RESET" "$*"; }
err()  { printf '%s[x]%s %s\n' "$C_RED" "$C_RESET" "$*"; }
hdr()  { printf '\n%s== %s ==%s\n' "$C_CYN$C_BLD" "$*" "$C_RESET"; }
have() { command -v "$1" >/dev/null 2>&1; }

DO_APT=0; DO_GO=0; DO_PIP=0; DO_TPL=0; CHECK_ONLY=0
if [ $# -eq 0 ]; then DO_GO=1; DO_PIP=1; DO_TPL=1; fi
for a in "$@"; do
  case "$a" in
    --apt) DO_APT=1 ;;
    --go) DO_GO=1 ;;
    --pip) DO_PIP=1 ;;
    --templates) DO_TPL=1 ;;
    --check) CHECK_ONLY=1 ;;
    -h|--help)
      sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) err "unknown option: $a"; exit 2 ;;
  esac
done

GO_TOOLS=(
  "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
  "github.com/projectdiscovery/httpx/cmd/httpx@latest"
  "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  "github.com/hahwul/dalfox/v2@latest"
  "github.com/google/osv-scanner/v2/cmd/osv-scanner@latest"
  "github.com/gitleaks/gitleaks/v8@latest"
)

APT_PKGS=(nmap nikto whatweb wafw00f sqlmap feroxbuster sslyze dirsearch nodejs npm chromium-driver)
PIP_PKGS=(requests beautifulsoup4 selenium)
PIPX_APPS=(semgrep bandit pip-audit)

check_tools() {
  hdr "Tool status"
  local t
  for t in python3 git go pipx npm npx \
           subfinder whatweb wafw00f naabu nmap httpx nuclei nikto sslyze \
           feroxbuster dalfox sqlmap semgrep bandit gitleaks osv-scanner pip-audit; do
    if have "$t"; then ok "$t"; else warn "MISSING  $t"; fi
  done
  say ""
  say "VERTEX itself runs with just: python3 vertex.py --help"
  say "Missing tools are skipped automatically during a scan."
}

if [ "$CHECK_ONLY" -eq 1 ]; then check_tools; exit 0; fi

# ---------------------------------------------------------------- base checks
hdr "Checking prerequisites"
if ! have python3; then
  err "python3 is required. Install it first (e.g. sudo apt install python3)."
  exit 1
fi
ok "python3 $(python3 --version 2>&1 | awk '{print $2}')"

# ---------------------------------------------------------------- system pkgs
if [ "$DO_APT" -eq 1 ]; then
  hdr "System packages (apt)"
  if have apt-get; then
    have sudo || warn "sudo not found; run this script as root for --apt"
    sudo_cmd=""; have sudo && sudo_cmd="sudo"
    $sudo_cmd apt-get update -y || warn "apt-get update failed"
    for pkg in "${APT_PKGS[@]}"; do
      if dpkg -s "$pkg" >/dev/null 2>&1; then
        ok "$pkg already installed"
      else
        say "installing $pkg ..."
        $sudo_cmd apt-get install -y "$pkg" >/dev/null 2>&1 \
          && ok "$pkg" || warn "could not install $pkg (not in repo?) — skipping"
      fi
    done
  else
    warn "apt-get not found; install a Debian/Kali system or install packages manually"
  fi
fi

# ---------------------------------------------------------------- python libs
if [ "$DO_PIP" -eq 1 ]; then
  hdr "Python libraries"
  if python3 -m pip install --user --upgrade "${PIP_PKGS[@]}" >/dev/null 2>&1; then
    ok "installed: ${PIP_PKGS[*]}"
  elif python3 -m pip install --user --break-system-packages --upgrade "${PIP_PKGS[@]}" >/dev/null 2>&1; then
    ok "installed (--break-system-packages): ${PIP_PKGS[*]}"
  else
    warn "pip install failed — form/browser login may be unavailable"
    say "  try: sudo apt install -y python3-requests python3-bs4 python3-selenium"
  fi

  hdr "Python security tools (pipx)"
  if have pipx; then
    for app in "${PIPX_APPS[@]}"; do
      if have "$app"; then ok "$app already installed"; continue; fi
      pipx install "$app" >/dev/null 2>&1 && ok "$app" || warn "could not install $app"
    done
  else
    warn "pipx not found — install it (sudo apt install -y pipx) then re-run --pip"
  fi
fi

# ---------------------------------------------------------------- go tools
if [ "$DO_GO" -eq 1 ]; then
  hdr "Go tools (ProjectDiscovery + friends)"
  if have go; then
    export PATH="$PATH:$HOME/go/bin"
    for pkg in "${GO_TOOLS[@]}"; do
      name="${pkg##*/}"; name="${name%@*}"
      if have "$name"; then ok "$name already installed"; continue; fi
      say "go install $pkg ..."
      go install -v "$pkg" >/dev/null 2>&1 && ok "$name" || warn "failed: $name"
    done
    case ":$PATH:" in
      *":$HOME/go/bin:"*) ;;
      *) warn "add this to your shell rc: export PATH=\"\$PATH:\$HOME/go/bin\"" ;;
    esac
  else
    warn "go not found — install Go (sudo apt install -y golang-go) then re-run --go"
  fi
fi

# ---------------------------------------------------------------- templates
if [ "$DO_TPL" -eq 1 ]; then
  hdr "Nuclei templates"
  if have nuclei; then
    nuclei -update-templates -silent >/dev/null 2>&1 && ok "templates updated" \
      || warn "could not update templates (run: nuclei -update-templates)"
  else
    warn "nuclei not installed — skipping template update"
  fi
fi

# ---------------------------------------------------------------- setup 'vertex' command
hdr "Setup 'vertex' command"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$SCRIPT_DIR/vertex.py" ]; then
  chmod +x "$SCRIPT_DIR/vertex.py" 2>/dev/null || true
  mkdir -p "$HOME/.local/bin"
  ln -sf "$SCRIPT_DIR/vertex.py" "$HOME/.local/bin/vertex"
  ok "Linked: ~/.local/bin/vertex -> $SCRIPT_DIR/vertex.py"
  case ":$PATH:" in
    *":$HOME/.local/bin:"*) ok "PATH already includes ~/.local/bin" ;;
    *) warn "Add to your shell rc: export PATH=\"\$HOME/.local/bin:\$PATH\" (then run: source ~/.zshrc)" ;;
  esac
else
  warn "vertex.py not found next to install.sh"
fi

check_tools
say ""
ok "Done. Try: vertex --help  (or ./vertex.py --help)"
