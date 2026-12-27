#!/bin/sh
# An external resolver: gets the pointer as its only argument and prints the
# value. A real one would ask a secret store.
case $1 in
  "example://github/personal access token") echo "made-up-github-token" ;;
  *)
    echo "no such entry" >&2
    exit 1
    ;;
esac
