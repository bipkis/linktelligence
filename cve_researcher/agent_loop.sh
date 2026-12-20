#!/bin/sh
# Periodic single-host Grype runner.
# Kept in a separate file so Docker Compose does not interpolate shell variables.

interval="${GRYPE_SCAN_INTERVAL_SECONDS:-3600}"

case "$interval" in
    0)
        echo "[host-agent] scheduled Grype scans disabled (interval=0)"
        while :; do
            sleep 3600
        done
        ;;
    ''|*[!0-9]*)
        echo "[host-agent] GRYPE_SCAN_INTERVAL_SECONDS must be 0 or an integer >= 60" >&2
        exit 2
        ;;
esac

if [ "$interval" -lt 60 ]; then
    echo "[host-agent] GRYPE_SCAN_INTERVAL_SECONDS must be 0 or an integer >= 60" >&2
    exit 2
fi

echo "[host-agent] Grype scan interval: ${interval}s"

while :; do
    python -m cve_researcher.agent --root /host --host-root /host
    rc=$?
    echo "[host-agent] scan exit: $rc"
    sleep "$interval"
done
