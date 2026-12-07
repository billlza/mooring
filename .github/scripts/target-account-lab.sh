#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Run exclusively on the disposable GitHub-hosted runner. No real deployment is used.
set -euo pipefail

work=$(mktemp -d)
test_bin=$(cargo test --locked -p mooring-agent --bin mooring-agent --no-run --message-format=json |
    jq -ser 'map(select(.reason=="compiler-artifact" and .profile.test and .target.name=="mooring-agent")) | if length == 1 then .[0].executable else error("expected one agent test binary") end')
sudo env MOORING_HOST_LAB="$work" "$test_bin" --ignored --exact tests::txn::host_accounts::provision_the_target_account_lab

ns=mooring-target-lab
unit=mooring-target-isolation-lab.service
sudo ip netns add "$ns"
sudo ip -n "$ns" link set lo up
sed '1,/^---$/d' contract/golden/1-node-1-user/vps-lon1-nftables.conf.snap > "$work/rules.nft"
sudo ip netns exec "$ns" nft -f "$work/rules.nft"
sudo ip netns exec "$ns" python3 -m http.server 10085 --bind 127.0.0.1 --directory "$work" &
server=$!
trap 'sudo systemctl stop "$unit"; sudo kill "$server" 2>/dev/null || true; sudo ip netns del "$ns"' EXIT
sudo ip netns exec "$ns" runuser -u mooring-watch -- curl --noproxy '*' --fail --silent --retry 5 --retry-connrefused --retry-delay 1 http://127.0.0.1:10085/ >/dev/null

# Keep the rendered service user, group, filesystem restrictions and capabilities.
# Replace only its probe, its configuration precondition and its test network.
sudo install -m 644 "$work/target.service" "/run/systemd/system/$unit"
sudo mkdir -p "/run/systemd/system/$unit.d"
cat > "$work/check.py" <<'PY'
import errno
import os
import pathlib
import pwd
import socket
assert pwd.getpwuid(os.getuid()).pw_name == "mooring-target-check"
target = pathlib.Path("/var/lib/mooring/target/reading.json")
with os.fdopen(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o640), "w") as handle:
    handle.write("target measurement\n")
try:
    pathlib.Path("/var/lib/mooring/watch/target-lab-write").write_text("unexpected write")
except OSError as error:
    if error.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
        raise
else:
    raise RuntimeError("target service wrote to the watch directory")
try:
    sock = socket.create_connection(("127.0.0.1", 10085), timeout=2)
except OSError as error:
    if error.errno not in (errno.EACCES, errno.EPERM, errno.ECONNREFUSED):
        raise
else:
    sock.close()
    raise RuntimeError("target service reached the management listener")
PY
sudo install -m 644 "$work/check.py" /run/mooring-target-isolation-lab.py
cat <<EOF | sudo tee "/run/systemd/system/$unit.d/lab.conf" >/dev/null
[Unit]
ConditionPathExists=
[Service]
ExecStart=
ExecStart=/usr/bin/python3 /run/mooring-target-isolation-lab.py
NetworkNamespacePath=/run/netns/$ns
EOF
sudo systemctl daemon-reload
sudo systemctl start "$unit"
[[ $(sudo runuser -u mooring-watch -- cat /var/lib/mooring/target/reading.json) == "target measurement" ]]
[[ $(sudo stat -c '%a:%U:%G' /var/lib/mooring/target) == 2750:mooring-target-check:mooring ]]
sudo ip netns exec "$ns" runuser -u mooring-watch -- curl --noproxy '*' --fail --silent http://127.0.0.1:10085/ >/dev/null
