#!/bin/bash
# Fetch open blocklists into ~/.rustwall/blocklists for `rustwall dns`.
#
# Formats are hosts files, so one parser handles all of them.
set -euo pipefail
DEST="${HOME}/.rustwall/blocklists"
mkdir -p "$DEST"

fetch() {
    local name="$1" url="$2"
    echo "fetching ${name}"
    curl -fL --retry 2 --progress-bar "$url" -o "${DEST}/${name}.txt"
    printf '  %s: %s lines\n' "$name" "$(wc -l < "${DEST}/${name}.txt" | tr -d ' ')"
}

fetch stevenblack "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
fetch oisd-small  "https://small.oisd.nl/domainswild"
fetch 1hosts-lite "https://raw.githubusercontent.com/badmojr/1Hosts/master/Lite/hosts.txt"

echo
echo "sources: StevenBlack (MIT), OISD (free), 1Hosts (free) — see each project for terms."
echo "run: rustwall dns --list ${DEST}/stevenblack.txt --list ${DEST}/oisd-small.txt"
