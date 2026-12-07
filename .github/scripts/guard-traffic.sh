#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Run on the hosted Linux runner after its engine accounts exist.
set -euo pipefail

rules=$1
guarded=$2
node=mooring-guard-node
peer=mooring-guard-peer
work=$(mktemp -d)
server=
cleanup() {
    if [[ -n "$server" ]]; then kill "$server" 2>/dev/null || true; fi
    ip netns del "$peer"
    ip netns del "$node"
    rm -r "$work"
}
ip netns add "$node"
ip netns add "$peer"
trap cleanup EXIT
ip -n "$node" link add wgexit type veth peer name peer0 netns "$peer"
ip -n "$node" addr add 192.0.2.1/30 dev wgexit
ip -n "$node" addr add 10.77.1.1/32 dev wgexit
ip -n "$node" addr add "$guarded/32" dev lo
ip -n "$peer" addr add 192.0.2.2/30 dev peer0
ip -n "$node" link set lo up
ip -n "$node" link set wgexit up
ip -n "$peer" link set lo up
ip -n "$peer" link set peer0 up
ip -n "$peer" route add 10.77.1.1/32 via 192.0.2.1 dev peer0
ip netns exec "$node" nft -f "$rules"

cat > "$work/echo.py" <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer

class Address(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.client_address[0].encode())

HTTPServer(("192.0.2.2", 8080), Address).serve_forever()
PY
ip netns exec "$peer" python3 "$work/echo.py" &
server=$!
ip netns exec "$peer" curl --noproxy '*' --fail --silent --show-error --retry 5 --retry-connrefused --retry-delay 1 --max-time 3 http://192.0.2.2:8080/ >/dev/null

request() {
    ip netns exec "$node" runuser -u mooring-xray -- curl --noproxy '*' --fail --silent --connect-timeout 2 --max-time 3 --interface "$1" http://192.0.2.2:8080/
}
expect_blocked() {
    if request "$1"; then
        echo "Unexpected delivery from $1" >&2
        return 1
    else
        local rc=$?
        [[ $rc == 7 || $rc == 28 ]]
    fi
}
nft_node() { ip netns exec "$node" nft "$@"; }

expect_blocked "$guarded"
nft_node delete element inet mooring exit_closed '{ "wgexit" }'
[[ $(request "$guarded") == 10.77.1.1 ]]
[[ $(request 10.77.1.1) == 10.77.1.1 ]]
nft_node get element inet mooring meter_out "{ $guarded . tcp }" >/dev/null
nft_node get element inet mooring meter_in "{ $guarded }" >/dev/null
nft_node add element inet mooring abuse_cut "{ $guarded }"
expect_blocked "$guarded"
[[ $(request 10.77.1.1) == 10.77.1.1 ]]
nft_node delete element inet mooring abuse_cut "{ $guarded }"
[[ $(request "$guarded") == 10.77.1.1 ]]
