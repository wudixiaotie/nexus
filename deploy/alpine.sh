#!/bin/sh
# Alpine deploy: nexus (127.0.0.1:8888, ACME TLS-ALPN-01) + shoes (0.0.0.0:443).
# Usage: deploy/alpine.sh <VPS_NAME>
# Domain: <domain>
# Optional: DNS_TOKEN, SSH_PORT (default 22), NEXUS_BIN (local musl binary)

set -eu

VPS_NAME="${1:?Usage: $0 <VPS_NAME>}"
DOMAIN="${DOMAIN}"
SSH_PORT="${SSH_PORT:-22}"
CERT_DIR="/var/lib/nexus/certs"
CERT="${CERT_DIR}/${DOMAIN}.crt"
KEY="${CERT_DIR}/${DOMAIN}.key"
SHOES_DIR="/etc/shoes"

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root" >&2
  exit 1
fi

sysctl_set() {
  key="$1"
  value="$2"
  sysctl -w "${key}=${value}" >/dev/null
  if grep -q "^${key}=" /etc/sysctl.conf 2>/dev/null; then
    sed -i "s|^${key}=.*|${key}=${value}|" /etc/sysctl.conf
  else
    echo "${key}=${value}" >> /etc/sysctl.conf
  fi
}

echo "==> swap, fq+bbr, disable ipv6"
if ! grep -q '^/swapfile ' /etc/fstab 2>/dev/null; then
  if [ ! -f /swapfile ]; then
    dd if=/dev/zero of=/swapfile bs=1M count=512 status=none
    chmod 600 /swapfile
    mkswap /swapfile >/dev/null
  fi
  swapon /swapfile 2>/dev/null || true
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi
sysctl_set vm.swappiness 20
sysctl_set net.ipv6.conf.all.disable_ipv6 1
sysctl_set net.ipv6.conf.default.disable_ipv6 1
sysctl_set net.core.default_qdisc fq
modprobe tcp_bbr 2>/dev/null || true
if ! grep -q '^tcp_bbr$' /etc/modules 2>/dev/null; then
  echo tcp_bbr >> /etc/modules
fi
sysctl_set net.ipv4.tcp_congestion_control bbr

echo "==> nftables drop-by-default"
apk add --no-cache nftables curl tar openssl >/dev/null
cat > /etc/nftables.nft << EOF
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iif "lo" accept
    ct state established,related accept
    tcp dport ${SSH_PORT} accept
    tcp dport 443 accept
    udp dport 443 accept
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
  }
  chain output {
    type filter hook output priority 0; policy accept;
  }
}
EOF
nft -f /etc/nftables.nft
rc-update add nftables default >/dev/null 2>&1 || rc-update add nftables >/dev/null

if [ -n "${DNS_TOKEN:-}" ]; then
  echo "==> dns ${VPS_NAME}"
  curl -fsS "https://www.example.com/update?domains=${VPS_NAME}&token=${DNS_TOKEN}&ip=" || true
  echo
fi

echo "==> users and cert directory"
addgroup -S nexus 2>/dev/null || true
adduser -S -D -H -h /var/lib/nexus -G nexus -s /sbin/nologin nexus 2>/dev/null || true
addgroup -S shoes 2>/dev/null || true
adduser -S -D -H -G shoes -s /sbin/nologin shoes 2>/dev/null || true
addgroup shoes nexus 2>/dev/null || true
mkdir -p "$CERT_DIR" "$SHOES_DIR" /var/log
chown -R nexus:nexus /var/lib/nexus
chmod 2750 "$CERT_DIR"
touch /var/log/nexus.log /var/log/shoes.log
chown nexus:nexus /var/log/nexus.log
chown shoes:nexus /var/log/shoes.log

echo "==> shoes binary"
SHOES_VER="$(curl -fsSL https://api.github.com/repos/cfal/shoes/releases/latest | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)"
[ -n "$SHOES_VER" ] || { echo "cannot resolve shoes release" >&2; exit 1; }
tmpdir="$(mktemp -d)"
curl -fL "https://github.com/cfal/shoes/releases/download/${SHOES_VER}/shoes-${SHOES_VER}-x86_64-unknown-linux-musl.tar.gz" -o "$tmpdir/shoes.tgz"
tar -xzf "$tmpdir/shoes.tgz" -C "$tmpdir"
shoes_bin="$(find "$tmpdir" -type f -name shoes | head -n 1)"
[ -n "$shoes_bin" ] || { echo "shoes binary missing in archive" >&2; exit 1; }
install -m 0755 "$shoes_bin" /usr/local/bin/shoes
rm -rf "$tmpdir"

echo "==> nexus binary"
if [ -n "${NEXUS_BIN:-}" ]; then
  install -m 0755 "$NEXUS_BIN" /usr/local/bin/nexus
elif [ ! -x /usr/local/bin/nexus ]; then
  ndir="$(mktemp -d)"
  if ! curl -fL "https://github.com/wudixiaotie/nexus/releases/latest/download/nexus" -o "$ndir/nexus"; then
    echo "no nexus release yet. Build the musl binary and re-run with NEXUS_BIN=/path/to/nexus" >&2
    exit 1
  fi
  install -m 0755 "$ndir/nexus" /usr/local/bin/nexus
  rm -rf "$ndir"
fi

echo "==> credentials"
# Live listener user is alice. bob is stored beside the config; shoes v0.3
# accepts one user_id per VLESS block and one uuid/password per TUIC block.
keys="$(nexus reality-key)"
REALITY_PRIVATE="$(printf '%s\n' "$keys" | sed -n 's/^private_key=//p')"
REALITY_PUBLIC="$(printf '%s\n' "$keys" | sed -n 's/^public_key=//p')"
SHORT_ID="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
UUID_XIAOTIE="$(cat /proc/sys/kernel/random/uuid)"
UUID_YIFEI="$(cat /proc/sys/kernel/random/uuid)"
PASS_XIAOTIE="$(od -An -N18 -tx1 /dev/urandom | tr -d ' \n')"
PASS_YIFEI="$(od -An -N18 -tx1 /dev/urandom | tr -d ' \n')"
umask 077
cat > "${SHOES_DIR}/users.env" << EOF
# spare user is not loaded by shoes. Swap UUID/PASS into config.yaml and restart shoes to switch.
DOMAIN=${DOMAIN}
REALITY_PUBLIC=${REALITY_PUBLIC}
SHORT_ID=${SHORT_ID}
XIAOTIE_UUID=${UUID_XIAOTIE}
XIAOTIE_TUIC_PASSWORD=${PASS_XIAOTIE}
YIFEI_UUID=${UUID_YIFEI}
YIFEI_TUIC_PASSWORD=${PASS_YIFEI}
EOF
chmod 0600 "${SHOES_DIR}/users.env"
chown root:nexus "${SHOES_DIR}/users.env"

write_shoes() {
  phase="$1"
  umask 027
  {
    cat << EOF
- address: "0.0.0.0:443"
  protocol:
    type: tls
    reality_targets:
      "${DOMAIN}":
        private_key: "${REALITY_PRIVATE}"
        short_ids: ["${SHORT_ID}", ""]
        dest: "127.0.0.1:8888"
        vision: true
        protocol:
          type: vless
          user_id: "${UUID_XIAOTIE}"
          udp_enabled: true
  rules:
    - masks:
        - "10.0.0.0/8"
        - "172.16.0.0/12"
        - "192.168.0.0/16"
        - "127.0.0.0/8"
        - "100.64.0.0/10"
        - "fc00::/7"
        - "fe80::/10"
        - "::1/128"
      action: block
    - masks:
        - "0.0.0.0/0"
        - "::/0"
      action: allow
      client_chain:
        protocol:
          type: direct
EOF
    if [ "$phase" = tuic ]; then
      cat << EOF
- address: "0.0.0.0:443"
  transport: quic
  quic_settings:
    cert: ${CERT}
    key: ${KEY}
  protocol:
    type: tuic
    uuid: "${UUID_XIAOTIE}"
    password: "${PASS_XIAOTIE}"
    zero_rtt_handshake: false
  rules:
    - masks:
        - "10.0.0.0/8"
        - "172.16.0.0/12"
        - "192.168.0.0/16"
        - "127.0.0.0/8"
        - "100.64.0.0/10"
        - "fc00::/7"
        - "fe80::/10"
        - "::1/128"
      action: block
    - masks:
        - "0.0.0.0/0"
        - "::/0"
      action: allow
      client_chain:
        protocol:
          type: direct
EOF
    fi
  } > "${SHOES_DIR}/config.yaml"
  chown root:nexus "${SHOES_DIR}/config.yaml"
  chmod 0640 "${SHOES_DIR}/config.yaml"
}

echo "==> openrc"
cat > /etc/init.d/nexus << EOF
#!/sbin/openrc-run
name="nexus"
description="nexus HTTPS and chat API"
command="/usr/local/bin/nexus"
command_args="serve --domain ${DOMAIN}"
command_user="nexus:nexus"
command_background=true
pidfile="/run/nexus.pid"
output_log="/var/log/nexus.log"
error_log="/var/log/nexus.log"
directory="/var/lib/nexus"
depend() {
  need net
  after nftables
}
EOF
cat > /etc/init.d/shoes << EOF
#!/sbin/openrc-run
name="shoes"
description="VLESS Reality and TUIC"
command="/usr/local/bin/shoes"
command_args="${SHOES_DIR}/config.yaml"
command_user="shoes:nexus"
command_background=true
pidfile="/run/shoes.pid"
output_log="/var/log/shoes.log"
error_log="/var/log/shoes.log"
depend() {
  need net nexus
  after nftables
}
EOF
chmod 0755 /etc/init.d/nexus /etc/init.d/shoes

write_shoes reality
rc-update add nexus default >/dev/null 2>&1 || rc-update add nexus >/dev/null
rc-update add shoes default >/dev/null 2>&1 || rc-update add shoes >/dev/null
rc-service nexus restart >/dev/null 2>&1 || rc-service nexus start
rc-service shoes restart >/dev/null 2>&1 || rc-service shoes start

echo "==> waiting for ${CERT}"
i=0
while [ "$i" -lt 60 ]; do
  if [ -s "$CERT" ] && [ -s "$KEY" ]; then
    break
  fi
  i=$((i + 1))
  sleep 5
done
if [ ! -s "$CERT" ]; then
  echo "certificate was not issued. Check /var/log/nexus.log and that ${DOMAIN} points here." >&2
  exit 1
fi

write_shoes tuic
rc-service shoes restart

echo "==> certificate"
openssl x509 -in "$CERT" -noout -text | grep -E 'Public Key Algorithm|ASN1 OID|prime384v1|secp384r1' || true
curl -fsS --max-time 15 --curves X25519MLKEM768 "https://${DOMAIN}/health" || true
echo

echo "==> client (user alice)"
echo "domain: ${DOMAIN}"
echo "vless+vision+reality tcp/443"
echo "  uuid: ${UUID_XIAOTIE}"
echo "  flow: xtls-rprx-vision"
echo "  sni: ${DOMAIN}"
echo "  fingerprint: chrome"
echo "  public_key: ${REALITY_PUBLIC}"
echo "  short_id: ${SHORT_ID}"
echo "tuic v5 udp/443"
echo "  uuid: ${UUID_XIAOTIE}"
echo "  password: ${PASS_XIAOTIE}"
echo "  alpn: h3"
echo "  congestion: bbr (client side; shoes has no congestion_control key)"
echo "  zero_rtt: false"
echo "spare user bob is in ${SHOES_DIR}/users.env and is not active."
