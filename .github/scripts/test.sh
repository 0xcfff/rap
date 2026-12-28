#!/usr/bin/env bash
# Runs the tests and fails if a spec was skipped: here, a skipped spec means
# that something it needs, such as PostgreSQL or SOPS, is missing.
# Usage: test.sh [PACKAGE...], by default all packages
set -euo pipefail

cd "$(dirname "$0")/../.."
if (($# == 0)); then set -- ./...; fi

folders=$(go list -f '{{if or .TestGoFiles .XTestGoFiles}}{{.Dir}}{{end}}' "$@")
if [[ -z $folders ]]; then
  echo "no tests in $*" >&2
  exit 1
fi
reports=() # each package writes one into its own folder
while IFS= read -r folder; do reports+=("$folder/ginkgo-report.json"); done <<<"$folders"
rm -f "${reports[@]}"
trap 'rm -f "${reports[@]}"' EXIT

go test -count=1 "$@" -args -ginkgo.json-report=ginkgo-report.json

# jq fails if a report is missing.
jq -rs '[.[][].SpecReports[] | select(.LeafNodeType == "It")]
  | "\(map(select(.State == "passed")) | length) of \(length) specs passed"' "${reports[@]}"
skipped=$(jq -r '.[].SpecReports[] | select(.State == "skipped" or .State == "pending")
  | "\(.State): \((.ContainerHierarchyTexts // []) + [.LeafNodeText] | join(" ")): \(.Failure.Message // "no reason")"' "${reports[@]}")
if [[ -n $skipped ]]; then
  echo "$skipped" >&2
  echo "specs were not run; every one has to run here" >&2
  exit 1
fi
