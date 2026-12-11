#!/bin/bash
# Fetch the DB-IP Lite country database used by the connection map.
#
# Data: "IP Geolocation by DB-IP" (https://db-ip.com), CC BY 4.0.
# Downloaded once, explicitly, into ~/.rustwall. The app never performs
# per-address network lookups.
set -euo pipefail

DEST="${HOME}/.rustwall"
mkdir -p "$DEST"
MONTH="$(date +%Y-%m)"
PREV_MONTH="$(date -v-1m +%Y-%m 2>/dev/null || date -d '1 month ago' +%Y-%m 2>/dev/null || echo "$MONTH")"

fetch_db() {
    local prefix="$1" out="$2"
    local tmp_gz="${DEST}/${out}.tmp-$$.gz"
    local tmp_csv="${DEST}/${out}.tmp-$$"
    trap 'rm -f "$tmp_gz" "$tmp_csv"' RETURN
    local url="https://download.db-ip.com/free/${prefix}-${MONTH}.csv.gz"
    echo "downloading ${url}"
    if ! curl -fL --retry 2 --progress-bar "$url" -o "$tmp_gz"; then
        url="https://download.db-ip.com/free/${prefix}-${PREV_MONTH}.csv.gz"
        echo "current month unavailable; trying ${url}"
        curl -fL --retry 2 --progress-bar "$url" -o "$tmp_gz"
    fi
    gunzip -c "$tmp_gz" > "$tmp_csv"
    mv "$tmp_csv" "${DEST}/${out}"
    rm -f "$tmp_gz"
    local count
    count="$(wc -l < "${DEST}/${out}" | tr -d ' ')"
    echo "wrote ${DEST}/${out} (${count} ranges)"
}

fetch_db "dbip-country-lite" "dbip-country-lite.csv"
fetch_db "dbip-asn-lite" "dbip-asn-lite.csv"
echo
echo "Attribution: IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
