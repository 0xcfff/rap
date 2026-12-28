#!/bin/sh
# Hangs with a child in a session of its own, which holds the output open.
setsid sleep 20 &
wait
