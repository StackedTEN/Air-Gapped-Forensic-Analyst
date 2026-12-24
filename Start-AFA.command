#!/bin/sh
# The file to double-click on a Mac. It does what start-afa.sh does.
exec "$(dirname -- "$0")/start-afa.sh" "$@"
