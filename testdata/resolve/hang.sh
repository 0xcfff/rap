#!/bin/sh
# Hangs together with a child that shares its output. In the folder after
# "://" the child creates "started" and, if it lives long enough, "survived".
dir=${1#*://}
echo "s3cret-value"
echo "waiting for the store" >&2
(touch "$dir/started"; sleep 2; touch "$dir/survived"; sleep 60) &
wait
