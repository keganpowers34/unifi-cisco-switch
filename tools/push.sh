#!/bin/sh
# Copy adapter files to flash:unifi/ over the LAN, driven from the serial console, and restart the adapter.
#
#   HOST=<this computer's IP> tools/push.sh adapter/unifi_core.tcl [more files...]
#
# The adapter is stopped first (flash:unifi/STOP) and only started again if every checksum matches.
# Never push state.txt: the switch's own copy holds the current adoption key.
set -e
: "${HOST:?set HOST to the IP address of this computer, as seen from the switch}"
PORT=${PORT:-8199}
HERE=$(cd "$(dirname "$0")" && pwd)
CONSOLE=${CONSOLE:-"python3 $HERE/console.py"}
[ $# -gt 0 ] || { echo "usage: HOST=<ip> $0 file..."; exit 2; }
D=$(mktemp -d)
for f in "$@"; do
    case $(basename "$f") in state.*) echo "refusing to push $f"; exit 2;; esac
    cp "$f" "$D/"
done
echo stop > "$D/STOP"
python3 -m http.server "$PORT" --bind "$HOST" --directory "$D" >/dev/null 2>&1 &
HP=$!
trap 'kill $HP 2>/dev/null; rm -r "$D"' EXIT
sleep 1
fetch() { $CONSOLE "\r" "enable\r" "copy http://$HOST:$PORT/$1 flash:unifi/$1\r" "\r" "\r" | grep -E "copied|rror" || true; }

fetch STOP
n=1
for i in 1 2 3 4 5 6; do
    sleep "${POLL:-10}"
    n=$($CONSOLE "\r" "enable\r" "show event manager policy active | include UNIFI\r" | grep -c running || true)
    [ "$n" = 0 ] && break
done
[ "$n" = 0 ] || { echo "the adapter is still running - nothing copied; delete flash:unifi/STOP to undo"; exit 1; }
for f in "$@"; do fetch "$(basename "$f")"; done
for f in "$@"; do
    b=$(basename "$f")
    want=$(md5sum "$f" | cut -d' ' -f1)
    if $CONSOLE "\r" "enable\r" "verify /md5 flash:unifi/$b\r" | grep -q "$want"; then
        echo "md5 ok: $b"
    else
        echo "MD5 MISMATCH: $b - STOP left in place, the adapter stays off"
        exit 1
    fi
done
$CONSOLE "\r" "enable\r" "delete /force flash:unifi/STOP\r" >/dev/null
echo "done - the adapter starts again within 60 s"
