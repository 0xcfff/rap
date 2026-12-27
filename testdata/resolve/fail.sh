#!/bin/sh
# Prints a value, then fails.
echo "s3cret-value"
echo "entry not found" >&2
echo "is the store open?" >&2
exit 3
