#!/usr/bin/env bash
# Writes a summary in Markdown for a failed run of the SOPS compatibility suite.
# Usage: explain-sops-failure.sh OUTPUT
set -euo pipefail

page=docs/engineering/sops-compatibility.md
echo "## SOPS compatibility is not proven"
echo
echo "Report this to the user with the reason and the possible fixes. Do not weaken or skip a case. Causes and fixes: \`$page\`."
echo
if [[ ! -s ${1:-} ]]; then
  echo "The suite did not run: see the failed step."
  exit
fi
# Four spaces make it code, whatever the output contains. GitHub takes 1 MiB.
{ grep -A 12 -E 'SOPS compatibility is broken|\[FAILED\]|\[PANICKED\]|^skipped: |^pending: |build failed' "$1" || tail -n 60 "$1"; } |
  { head -n 400; cat >/dev/null; } | sed 's/^/    /'
