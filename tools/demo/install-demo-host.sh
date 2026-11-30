#!/usr/bin/env bash
# Install or refresh the Strat9 OS demo host (run as root on the VM).
#   sudo bash install-demo-host.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

install -d -m 0755 /usr/local/lib/strat9-demo
install -d -m 0750 -o strat9demo -g kvm /var/lib/strat9-demo/run
find /var/lib/strat9-demo/run -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
install -m 0755 "${HERE}/broker.py" /usr/local/lib/strat9-demo/broker.py
install -m 0644 "${HERE}/strat9-demo-broker.service" /etc/systemd/system/strat9-demo-broker.service
install -m 0644 "${HERE}/nginx-demo.conf" /etc/nginx/sites-available/strat9-demo
ln -sf /etc/nginx/sites-available/strat9-demo /etc/nginx/sites-enabled/strat9-demo

# The single shared guest is replaced by per-session guests.
systemctl disable --now strat9-demo-qemu.service strat9-demo-ws.service 2>/dev/null || true
rm -f /etc/systemd/system/strat9-demo-qemu.service /etc/systemd/system/strat9-demo-ws.service

systemctl daemon-reload
systemctl enable strat9-demo-broker.service
systemctl restart strat9-demo-broker.service
nginx -t
systemctl restart nginx

systemctl --no-pager --lines=5 status strat9-demo-broker.service || true
