#!/usr/bin/env bash
set -euo pipefail

# Universal zero-Node installer for the residential-egress Agent Skill.
# Works across Claude Code, Codex, Hermes, Grok, Antigravity, Cursor, OpenClaw,
# and the shared ~/.agents/skills registry.

SKILL_NAME="residential-egress"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILL_SRC="${REPO_DIR}/skills/${SKILL_NAME}"

MODE="symlink"
DRY_RUN=0
UNINSTALL=0
TARGETS=""
BACKUP=0

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

Install the `residential-egress` skill into local AI agent skill directories.

Options:
  --target LIST   Comma-separated targets:
                  agents,claude,codex,hermes,grok,antigravity,cursor,openclaw
  --copy          Copy files instead of creating symlinks
  --backup        Move a conflicting installation to a unique backup before replacing it
  --uninstall     Remove matching symlinks or archive managed copies
  --dry-run       Show planned actions without modifying files
  -h, --help      Show this help message

Examples:
  ./install.sh                              # Auto-detect installed agents
  ./install.sh --target claude,codex,hermes # Install to specific agents
  ./install.sh --copy --target agents       # Copy into ~/.agents/skills
  ./install.sh --uninstall                  # Cleanly uninstall
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      if [[ ! "${2:-}" =~ ^[a-z]+(,[a-z]+)*$ ]]; then
        echo "Expected a comma-separated target list." >&2
        exit 2
      fi
      TARGETS="$2"
      shift 2
      ;;
    --backup) BACKUP=1; shift ;;
    --copy)
      MODE="copy"
      shift
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ ! -f "${SKILL_SRC}/SKILL.md" ]]; then
  echo "Error: skill source not found at ${SKILL_SRC}/SKILL.md" >&2
  exit 1
fi

target_dir_for() {
  case "$1" in
    agents)      echo "${HOME}/.agents/skills" ;;
    claude)      echo "${HOME}/.claude/skills" ;;
    codex)       echo "${HOME}/.codex/skills" ;;
    hermes)      echo "${HOME}/.hermes/skills" ;;
    grok)        echo "${HOME}/.grok/skills" ;;
    antigravity) echo "${HOME}/.gemini/config/skills" ;;
    cursor)      echo "${HOME}/.cursor/skills" ;;
    openclaw)    echo "${HOME}/.openclaw/skills" ;;
    *)
      echo "Error: unknown target '$1'" >&2
      exit 1
      ;;
  esac
}

parent_dir_for() {
  case "$1" in
    agents)      echo "${HOME}/.agents" ;;
    claude)      echo "${HOME}/.claude" ;;
    codex)       echo "${HOME}/.codex" ;;
    hermes)      echo "${HOME}/.hermes" ;;
    grok)        echo "${HOME}/.grok" ;;
    antigravity) echo "${HOME}/.gemini/config" ;;
    cursor)      echo "${HOME}/.cursor" ;;
    openclaw)    echo "${HOME}/.openclaw" ;;
  esac
}

SELECTED=()
if [[ -n "${TARGETS}" ]]; then
  IFS=',' read -r -a SELECTED <<< "${TARGETS}"
else
  for name in agents claude codex hermes grok antigravity cursor openclaw; do
    pdir="$(parent_dir_for "${name}")"
    if [[ -d "${pdir}" ]]; then
      SELECTED+=("${name}")
    fi
  done
  if [[ ${#SELECTED[@]} -eq 0 ]]; then
    SELECTED=("agents")
  fi
fi

# Validate all destinations before touching the first one.
for name in "${SELECTED[@]}"; do
  root="$(target_dir_for "$name")"
  dest="$root/$SKILL_NAME"
  if [[ -L "$dest" && "$(readlink "$dest")" == "$SKILL_SRC" ]]; then
    continue
  fi
  if [[ -e "$dest" || -L "$dest" ]]; then
    if [[ "$UNINSTALL" == 1 ]]; then
      if [[ -L "$dest" || ! -f "$dest/.residential-egress-copy" ]]; then
        echo "Refusing to uninstall an unmanaged target: $dest" >&2
        exit 1
      fi
    elif [[ "$BACKUP" != 1 ]]; then
      echo "Existing target: $dest. Use --backup to preserve it during upgrade." >&2
      exit 1
    fi
  fi
done

archive_target() {
  local folder
  folder="$(mktemp -d "$root/.egress-backup.XXXXXXXX")"
  mv "$dest" "$folder/$SKILL_NAME"
  echo "Preserved previous installation in $folder/$SKILL_NAME"
}

for name in "${SELECTED[@]}"; do
  root="$(target_dir_for "$name")"
  dest="$root/$SKILL_NAME"
  ours=0
  if [[ -L "$dest" && "$(readlink "$dest")" == "$SKILL_SRC" ]]; then
    ours=1
  fi
  if [[ "$UNINSTALL" == 1 ]]; then
    if [[ ! -L "$dest" && ! -e "$dest" ]]; then continue; fi
    if [[ "$DRY_RUN" == 1 ]]; then
      echo "[dry-run] uninstall $dest"
    elif [[ "$ours" == 1 ]]; then
      unlink "$dest"
    else
      archive_target
    fi
    continue
  fi
  if [[ "$ours" == 1 && "$MODE" == symlink ]]; then
    echo "Already linked: $dest"
    continue
  fi
  if [[ "$DRY_RUN" == 1 ]]; then
    echo "[dry-run] $MODE $SKILL_SRC -> $dest (backup conflicts)"
    continue
  fi
  mkdir -p "$root"
  stage="$(mktemp -d "$root/.egress-stage.XXXXXXXX")"
  if [[ "$MODE" == copy ]]; then
    cp -R "$SKILL_SRC" "$stage/$SKILL_NAME"
    touch "$stage/$SKILL_NAME/.residential-egress-copy"
  else
    ln -s "$SKILL_SRC" "$stage/$SKILL_NAME"
  fi
  if [[ -L "$dest" || -e "$dest" ]]; then archive_target; fi
  mv "$stage/$SKILL_NAME" "$dest"
  rmdir "$stage"
  echo "Installed ($MODE) $name: $dest"
done
