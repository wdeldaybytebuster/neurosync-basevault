#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/secrets-manager"
BIN_DIR="$HOME/.local/bin"
SRC_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

say() { printf '%s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

command -v node >/dev/null 2>&1 ||
  die "Node.js 24+ is required. Install Node.js 24 or newer (e.g. apt, brew, or nvm) and re-run install.sh."

node -e '
  const [major] = process.versions.node.split(".").map(Number);
  process.exit(major >= 24 ? 0 : 1);
' || die "Node.js 24 or newer is required (found $(node --version))."

[ -f "$SRC_DIR/package.json" ] && [ -d "$SRC_DIR/src" ] && [ -d "$SRC_DIR/public" ] && [ -d "$SRC_DIR/bin" ] ||
  die "Run install.sh from the NeuroSync BaseVault (secrets-manager) project root."

SRC_REAL="$(cd -- "$SRC_DIR" && pwd -P)"
mkdir -p "$(dirname -- "$APP_DIR")" "$BIN_DIR"
APP_REAL="$(cd -- "$APP_DIR" 2>/dev/null && pwd -P || true)"
if [ -n "$APP_REAL" ] && [ "$SRC_REAL" = "$APP_REAL" ]; then
  die "The install directory is the source directory. Run the installer from a separate checkout."
fi

# The swap is protected: if anything fails after the old installation is
# moved aside, the old tree is restored.
OLD_DIR=""
STAGE=""
SWAPPED=0

restore_old_installation() {
  if [ -n "$OLD_DIR" ] && [ -d "$OLD_DIR" ]; then
    if [ -d "$APP_DIR" ]; then
      rm -rf "$APP_DIR"
    fi
    mv "$OLD_DIR" "$APP_DIR"
  fi
}

on_exit() {
  local rc=$?
  if [ "$SWAPPED" -ne 1 ]; then
    if [ -n "$STAGE" ] && [ -d "$STAGE" ]; then
      rm -rf "$STAGE"
    fi
    restore_old_installation
  fi
  exit "$rc"
}

on_error() {
  exit 1
}

trap on_exit EXIT
trap on_error ERR

# Stage the full tree alongside $APP_DIR.
STAGE="$(mktemp -d "${APP_DIR}.stage.XXXXXX")"
cp -R "$SRC_DIR/src" "$SRC_DIR/public" "$SRC_DIR/bin" "$STAGE/"
if [ -d "$SRC_DIR/skills" ]; then
  cp -R "$SRC_DIR/skills" "$STAGE/"
fi
cp "$SRC_DIR/package.json" "$STAGE/"
if [ -f "$SRC_DIR/LICENSE" ]; then
  cp "$SRC_DIR/LICENSE" "$STAGE/"
fi
chmod +x "$STAGE/bin/secrets.mjs"

# Swap: move the existing installation aside, then move the stage into place.
if [ -d "$APP_DIR" ]; then
  OLD_DIR="${APP_DIR}.old.$$"
  rm -rf "$OLD_DIR"
  mv "$APP_DIR" "$OLD_DIR"
fi
mv "$STAGE" "$APP_DIR"
STAGE=""

# Link the commands before discarding the old tree. If linking fails, the
# EXIT/ERR trap removes the new tree and restores $OLD_DIR.
ln -sfn "$APP_DIR/bin/secrets.mjs" "$BIN_DIR/Secrets"
ln -sfn "$APP_DIR/bin/secrets.mjs" "$BIN_DIR/BaseVault"

# The old tree is only removed after the swap and link succeeded.
if [ -n "$OLD_DIR" ] && [ -d "$OLD_DIR" ]; then
  rm -rf "$OLD_DIR"
fi
SWAPPED=1

install_skills() {
  case "${SECRETS_INSTALL_SKILLS:-1}" in
    0 | false | FALSE | no | NO) return 0 ;;
  esac
  local source="$APP_DIR/skills/secrets-vault"
  [ -d "$source" ] || return 0

  local targets=("$HOME/.agents/skills")
  local opencode_dir="${XDG_CONFIG_HOME:-$HOME/.config}/opencode"
  if [ -d "$opencode_dir" ]; then
    targets+=("$opencode_dir/skills")
  elif [ -d "$HOME/.config/opencode" ]; then
    targets+=("$HOME/.config/opencode/skills")
  fi
  for client_dir in .claude .gemini .qwen .copilot .codex .cursor; do
    if [ -d "$HOME/$client_dir" ]; then
      targets+=("$HOME/$client_dir/skills")
    fi
  done

  for base in "${targets[@]}"; do
    local target="$base/secrets-vault"
    if mkdir -p "$base" && rm -rf "$target" && cp -R "$source" "$target"; then
      SKILLS_INSTALLED=1
      say "Skill installed: $target"
    else
      say "Warning: could not install the skill at $target" >&2
    fi
  done
}

SKILLS_INSTALLED=0
install_skills

say ""
say "NeuroSync BaseVault installed."
say "Next: issue an agent token in the web UI, then connect your harness."
say "  Commands: $BIN_DIR/BaseVault (alias: $BIN_DIR/Secrets)"
say "  App:      $APP_DIR"
say "  Data:     ${XDG_STATE_HOME:-$HOME/.local/state}/secrets-manager"
say ""

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    say "$BIN_DIR is not on your PATH. Add this to ~/.bashrc or ~/.zshrc:"
    say "  export PATH=\"\$HOME/.local/bin:\$PATH\""
    say ""
    ;;
esac

say "MCP (one command per harness):"
say "  Secrets connect --list"
say "  Secrets connect claude        # opencode, claude, cursor, antigravity (agy),"
say "                                # windsurf, cline, roo, codex, freebuff, qwen,"
say "                                # vscode (copilot), zed"
say "  Secrets connect generic --print --format json"
say ""
say "The token prompt is hidden and never logged. Existing client"
say "configuration is merged, not replaced, and written with mode 0600."
if [ "$SKILLS_INSTALLED" -eq 1 ]; then
  say ""
  say "Skill installed under ~/.agents/skills/secrets-vault (and existing"
  say "OpenCode, Claude, Gemini/Antigravity, Qwen, Copilot, Codex, and"
  say "Cursor directories when present)."
  say "Set SECRETS_INSTALL_SKILLS=0 to skip skill installation."
fi
say ""
say "Start the UI with:  BaseVault   (or: Secrets)"
say "The command starts the daemon and opens a Chromium-based browser."
say "If a browser tab does not open automatically, run:  BaseVault status"
