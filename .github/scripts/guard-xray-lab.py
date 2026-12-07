# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate the two local-only Xray processes for the guarded traffic test."""

import json
import sys
from pathlib import Path


def write_configs(snapshot, output):
    golden = json.loads(snapshot.read_text().split("---\n", 2)[2])
    inbound = next(item for item in golden["inbounds"] if item["tag"] == "hy2-loop-in")
    policies = [rule for rule in golden["routing"]["rules"] if "user" in rule and "ip" not in rule]
    outbounds = [item for item in golden["outbounds"]
                 if item["tag"] in {"exit", "deny"} or item["tag"].startswith("exit-198.")]
    # The benchmark peer exists only on the isolated veth. Allow the pinned
    # freedom engine to reach it without changing the actual per-user routes,
    # sendThrough addresses, interface binding or kernel ruleset under test.
    for outbound in outbounds:
        if outbound["protocol"] == "freedom":
            outbound["settings"] = {"finalRules": [{"action": "allow", "ip": ["192.0.2.2"], "port": 8080}]}
    server = {"inbounds": [inbound], "outbounds": outbounds, "routing": {"rules": policies}}
    users = inbound["settings"]["clients"]
    assert len(users) == 2
    proxy_inputs, proxy_outputs, routing = [], [], []
    for i, account in enumerate(sorted(users, key=lambda user: user["email"] == "probe@hy2")):
        tag = f"identity-{i}"
        proxy_inputs.append({"tag": tag, "listen": "127.0.0.1", "port": 18080 + i,
                             "protocol": "http", "settings": {}})
        proxy_outputs.append({"tag": tag, "protocol": "vless", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": inbound["port"], "users": [
                {"id": account["id"], "encryption": "none"}]}]}})
        routing.append({"type": "field", "inboundTag": [tag], "outboundTag": tag})
    client = {"inbounds": proxy_inputs, "outbounds": proxy_outputs, "routing": {"rules": routing}}
    (output / "server.json").write_text(json.dumps(server))
    (output / "client.json").write_text(json.dumps(client))


if __name__ == "__main__":
    write_configs(Path(sys.argv[1]), Path(sys.argv[2]))
