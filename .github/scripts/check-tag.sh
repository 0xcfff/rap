#!/usr/bin/env bash
# Checks that the tag in TAG is a prefix and a semantic version with a leading
# v, such as v1.2.3 or v1.2.3-rc.1.
# Usage: TAG=... check-tag.sh [PREFIX]
#
# Build metadata (+...) is refused: Go modules and std references do not take it.
set -euo pipefail

prefix=${1-}
number='(0|[1-9][0-9]*)'
identifier='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
version=${TAG#"$prefix"}

if [[ $TAG != "$prefix"* || ! $version =~ ^v$number\.$number\.$number(-$identifier(\.$identifier)*)?$ ]]; then
  printf 'the tag %q must look like %sv1.2.3 or %sv1.2.3-rc.1\n' "$TAG" "$prefix" "$prefix" >&2
  exit 1
fi
echo "version $version"
