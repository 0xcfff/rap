#!/bin/sh
# Adds a line to the file after "://" on each call, then takes a moment.
echo call >> "${1#*://}"
sleep 0.3
echo "s3cret-value"
