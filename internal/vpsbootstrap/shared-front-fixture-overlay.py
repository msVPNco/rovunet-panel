#!/usr/bin/env python3
"""Build a CI-only Go overlay: exactly one private namespace and test CA.

Production sources and binaries are not modified; this overlay is never used
by release workflows. All transaction, identity, listener and TLS verification
logic remains intact. Only the expected generated unit (more restrictive) and
the Caddy certificate source differ from the ordinary production templates.
"""
import json
import pathlib
import sys

repo = pathlib.Path(sys.argv[1]).resolve()
work = pathlib.Path(sys.argv[2]).resolve()
work.mkdir(mode=0o700, parents=True, exist_ok=True)
replace = {}

def overlay(rel, old, new):
    src = repo / rel
    raw = src.read_text()
    if raw.count(old) != 1:
        raise SystemExit("fixture overlay anchor changed: " + rel)
    dst = work / rel.replace("/", "_")
    dst.write_text(raw.replace(old, new))
    replace[str(src)] = str(dst)

ns = "/run/netns/rovunet-shared-front-fixture"
overlay("internal/service/systemd.go",
        'content += "\\n[Install]\\nWantedBy=multi-user.target\\n"',
        'if u.Name == "rovunet-naive" || u.Name == "rovunet-vless" { content += "NetworkNamespacePath=' + ns + '\\n" }\n\tcontent += "\\n[Install]\\nWantedBy=multi-user.target\\n"')
overlay("cmd/nodes_shared_service.go",
        "ReadWritePaths=/var/lib/rovunet-quota/federation-manager\n[Install]",
        "ReadWritePaths=/var/lib/rovunet-quota/federation-manager\nNetworkNamespacePath=" + ns + "\n[Install]")
overlay("internal/transport/naive.go",
        "naiveCfg.Email, vlessRouteLines(vless)",
        '"/etc/rovunet/fixture-certs/leaf.pem /etc/rovunet/fixture-certs/leaf.key", vlessRouteLines(vless)')
(work / "overlay.json").write_text(json.dumps({"Replace": replace}))
