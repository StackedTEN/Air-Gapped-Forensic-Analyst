#!/bin/sh
# Starts the Air-Gapped Forensic Analyst and opens its page in the browser. Close the window to stop it.
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd) || exit 1
# first a Python that has everything AFA needs, then any that is new enough
for parts in ', typer, rich, requests, fastapi, uvicorn' ''; do
    for python in "$here/.venv/bin/python" python3 python3.14 python3.13 python3.12 python3.11 python3.10 python; do
        if "$python" -c "import sys$parts; sys.exit(sys.version_info < (3, 10))" >/dev/null 2>&1; then
            "$python" "$here/afa/start.py" "$@"
            end=$?
            if [ "$end" -ne 0 ] && [ -t 0 ]; then printf '  Press Enter to close this window. '; read -r _; fi
            exit "$end"
        fi
    done
done
printf '\n  AFA needs Python 3.10 or newer, and there is none on this computer.\n'
printf '  Get it from python.org or with the package manager of this system, then start this again.\n\n'
if [ -t 0 ]; then printf '  Press Enter to close this window. '; read -r _; fi
exit 1
