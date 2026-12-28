#!/bin/sh
# Prints the number of arguments and each argument in brackets.
printf '%s' "$#"
printf '[%s]' "$@"
