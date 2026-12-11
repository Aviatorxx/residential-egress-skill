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

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

Install the `residential-egress` skill into local AI agent skill directories.

Options:
  --target LIST   Comma-separated targets:
                  agents,claude,codex,hermes,grok,antigravity,cursor,openclaw
  --copy          Copy files instead of creating symlinks
  --uninstall     Remove installed skill from detected/selected targets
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
      TARGETS="${2:-}"
      shift 2
      ;;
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

chmod +x "${SKILL_SRC}/scripts/egress.py" 2>/dev/null || true

count=0
for name in "${SELECTED[@]}"; do
  dest_root="$(target_dir_for "${name}")"
  dest="${dest_root}/${SKILL_NAME}"

  if [[ "${UNINSTALL}" -eq 1 ]]; then
    if [[ -L "${dest}" || -d "${dest}" ]]; then
      if [[ "${DRY_RUN}" -eq 1 ]]; then
        echo "[dry-run] remove ${dest}"
      else
        rm -rf "${dest}"
        echo "Removed ${name}: ${dest}"
      fi
      count=$((count + 1))
    fi
    continue
  fi

  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[dry-run] ${MODE} ${SKILL_SRC} -> ${dest}"
  else
    mkdir -p "${dest_root}"
    rm -rf "${dest}"
    if [[ "${MODE}" == "copy" ]]; then
      cp -R "${SKILL_SRC}" "${dest}"
      chmod +x "${dest}/scripts/egress.py" 2>/dev/null || true
    else
      ln -s "${SKILL_SRC}" "${dest}"
    fi
    echo "Installed (${MODE}) ${name}: ${dest}"
  fi
  count=$((count + 1))
done

echo ""
if [[ "${UNINSTALL}" -eq 1 ]]; then
  echo "Done. Removed ${SKILL_NAME} from ${count} target(s)."
else
  echo "Done. Installed ${SKILL_NAME} to ${count} target(s)."
  echo "Verify CLI: python3 \"${SKILL_SRC}/scripts/egress.py\" doctor"
fi
