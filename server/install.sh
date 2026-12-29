#!/usr/bin/env bash
# Installs or updates the WARLINK connection server on Ubuntu or Debian (x86-64).
#   curl -fsSL https://raw.githubusercontent.com/m-ahsan139/warlink/main/server/install.sh | sudo bash
# It adds one small service and leaves websites on this machine alone.
set -euo pipefail
API=https://bnnxzdwfixzzcmrgzhwq.supabase.co/functions/v1/access; REL=https://github.com/m-ahsan139/warlink/releases/latest/download
[ "$(id -u)" = 0 ] || { echo "Run this as root: put sudo before bash."; exit 1; }
[ "$(uname -m)" = x86_64 ] || { echo "This server is not x86-64, which is the only type supported for now."; exit 1; }
systemctl stop warlink 2>/dev/null || true
for p in 41820 41821; do if ss -lun | grep -q ":$p "; then echo "UDP port $p is already used by another program."; exit 1; fi; done
if ss -ltn | grep -q ":41821 "; then echo "TCP port 41821 is already used by another program."; exit 1; fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; echo "Downloading"; curl -fsSL "$REL/warlink-server" -o "$T/warlink-server"; curl -fsSL "$REL/warlink-server.sha256" -o "$T/sum"
[ "$(cut -d' ' -f1 "$T/sum")" = "$(sha256sum "$T/warlink-server" | cut -d' ' -f1)" ] || { echo "The download is damaged. Try again."; exit 1; }
KEY=$(curl -fsSL "$API" | sed -n 's/.*"public_key":"\([^"]*\)".*/\1/p'); [ ${#KEY} = 44 ] || { echo "Could not read the public key from WARLINK."; exit 1; }
install -m 755 "$T/warlink-server" /usr/local/bin/warlink-server; printf 'WARLINK_TICKET_PUBLIC_KEY=%s\n' "$KEY" > /etc/warlink.env
cat > /etc/systemd/system/warlink.service <<'UNIT'
[Unit]
Description=WARLINK connection server
After=network-online.target
Wants=network-online.target
[Service]
EnvironmentFile=/etc/warlink.env
ExecStart=/usr/local/bin/warlink-server
Restart=always
RestartSec=2
DynamicUser=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
MemoryMax=200M
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload; systemctl enable --now warlink >/dev/null 2>&1; sleep 1
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then ufw allow 41820:41821/udp >/dev/null; ufw allow 41821/tcp >/dev/null; echo "Opened the ports in ufw."; fi
curl -fsS http://127.0.0.1:41821/health >/dev/null && echo && echo "WARLINK server is running. Address to send: $(curl -fsS4 https://api.ipify.org || hostname -I | cut -d' ' -f1)" && echo "If your provider has its own firewall, allow UDP 41820-41821 and TCP 41821 there."
