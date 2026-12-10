#!/bin/sh
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)" || exit 1
PYTHONPATH="$ROOT" exec python3 -s -m nord_thor.cli "$@"
