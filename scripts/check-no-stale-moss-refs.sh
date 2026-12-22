#!/usr/bin/env bash
# Delegates to the strict case-insensitive substring guard.
set -euo pipefail
exec "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/check-no-moss-refs.sh" "$@"
