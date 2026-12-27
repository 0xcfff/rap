#!/bin/sh
# Like count.sh, but fails.
echo call >> "${1#*://}"
exit 1
