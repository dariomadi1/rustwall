#!/bin/bash
# Verify that rustwall enforcement is real, not merely "rules loaded".
#
#   sudo ./scripts/validate-enforcement.sh
#
# Delegates to install-anchor.sh --verify-only, which:
#   * confirms the `anchor "rustwall"` reference is active in the main ruleset
#   * opens a loopback listener and proves a deny rule actually blocks it
#   * flushes the test rule and proves traffic flows again
#
# The previous version only printed the plan and the loaded anchor, which
# proved nothing: an anchor that the main ruleset does not reference is never
# evaluated. Run install-anchor.sh first if the anchor point is missing.

set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run with sudo (pfctl needs root)" >&2
    exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec "$ROOT/scripts/install-anchor.sh" --verify-only
