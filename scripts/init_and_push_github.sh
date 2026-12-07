#!/usr/bin/env bash
set -euo pipefail

REPO_NAME="${1:-usb-zeronet-bridge}"
VISIBILITY="${2:-private}" # private or public

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git init -b main
fi

git add -A
if ! git diff --cached --quiet; then
  git commit -m "feat: initial USB-ZeroNet-Bridge implementation with GitHub Actions CI"
fi

if command -v gh >/dev/null 2>&1; then
  echo "Creating GitHub repo '${REPO_NAME}' (${VISIBILITY}) via gh CLI and pushing..."
  gh repo create "${REPO_NAME}" "--${VISIBILITY}" --source=. --remote=origin --push
  echo "Done! Check the Actions tab on GitHub for Linux/Windows Rust binaries and Android APK."
else
  echo "gh CLI not found. Please create an empty repo named '${REPO_NAME}' on GitHub, then run:"
  echo "  git remote add origin https://github.com/<你的用户名>/${REPO_NAME}.git"
  echo "  git push -u origin main"
fi
