#!/bin/sh
set -e

die() {
    echo "错误: $*"
    exit 1
}

require_running() {
    if rc-service "$1" status >/dev/null 2>&1; then
        echo "   [通过] $1 正在运行"
    else
        die "$1 未在运行"
    fi
}

require_listen() {
    proto="$1"
    port="$2"
    if [ "$proto" = "tcp" ]; then
        netstat -ltn | awk '{print $4}' | grep -qE ":${port}$" || die "TCP ${port} 未监听"
    else
        netstat -lun | awk '{print $4}' | grep -qE ":${port}$" || die "UDP ${port} 未监听"
    fi
    echo "   [通过] ${proto}/${port} 正在监听"
}

# 用法: ./deploy.sh <名字>
# 例如: ./deploy.sh node1
# SSH 端口已由 reinstall.sh 配置，本脚本自动检测
VPS_NAME="${1:?错误: 请提供 VPS 名字！用法: $0 <名字>}"

# 自动检测已配置的 SSH 端口（来自 reinstall.sh 生成的 01-port.conf）
SSH_PORT=$(grep -E '^Port[[:space:]]+[0-9]+' /etc/ssh/sshd_config.d/01-port.conf 2>/dev/null | awk '{print $2}')
if [ -z "$SSH_PORT" ]; then
    # 备用检测方式
    SSH_PORT=$(sshd -T 2>/dev/null | awk '/^port / {print $2}')
fi
if [ -z "$SSH_PORT" ] || ! echo "$SSH_PORT" | grep -qE '^[0-9]+$'; then
    echo "错误: 无法检测到有效的 SSH 端口！请确认已使用 reinstall.sh --ssh-port 完成系统安装。"
    exit 1
fi
echo "检测到 SSH 端口: ${SSH_PORT}"

HOSTNAME="vps-${VPS_NAME}"
DOMAIN="${DOMAIN}"
ACME="acme-v02.api.letsencrypt.org"

# 可自定义端口（仅本机内部使用，无需防火墙放行）
CADDY_PORT=8888          # Caddy HTTPS 监听端口（TLS-ALPN-01 + Reality handshake）
NEXUS_PORT=6666          # /nexus/api/* 反向代理目标端口

echo "=========================================="
echo " 开始部署 Alpine 低内存 sing-box + Caddy"
echo " 主机名  : ${HOSTNAME}"
echo " 域名    : ${DOMAIN}"
echo " SSH端口 : ${SSH_PORT}"
echo " Caddy端口: ${CADDY_PORT} (内部)"
echo " Nexus端口: ${NEXUS_PORT} (内部)"
echo "=========================================="

# 检查 root 权限
if [ "$(id -u)" -ne 0 ]; then
    echo "错误: 请使用 root 账户运行此脚本！"
    exit 1
fi

# 安全检查：确保已配置 SSH 公钥
if [ ! -s /root/.ssh/authorized_keys ]; then
    echo "错误: 未检测到 /root/.ssh/authorized_keys 或文件为空！"
    echo "为防止禁用密码登录后彻底失去服务器控制权，请先配置 SSH 公钥后再运行此脚本。"
    exit 1
fi

ARCH=$(uname -m)
case "$ARCH" in
    x86_64)  ARCH="amd64" ;;
    aarch64) ARCH="arm64" ;;
    *) echo "错误: 不支持的 CPU 架构 $ARCH"; exit 1 ;;
esac
echo "-> 检测到系统架构: linux-$ARCH"

# 0. 设置登录欢迎界面
echo "-> [0/14] 设置新的登录欢迎界面..."
> /etc/motd
cat << 'EOF' > /etc/profile.d/motd.sh
#!/bin/sh
IP=$(ip -4 addr show eth0 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1)
[ -z "$IP" ] && IP=$(hostname -i 2>/dev/null | awk '{print $1}')
UPTIME=$(uptime | awk -F'( |,|:)+' '{print $6"h "$7"m"}')
MEM=$(free -m | awk '/Mem:/ {printf "%s/%sMB", $3, $2}')
DISK=$(df -h / | awk 'NR==2 {printf "%s/%s (%s)", $3, $2, $5}')

echo "=========================================="
echo " Welcome to Alpine Linux $(cat /etc/alpine-release)!"
echo "------------------------------------------"
echo " Hostname : $(hostname)"
echo " IP Addr  : ${IP:-Unknown}"
echo " Memory   : $MEM"
echo " Disk (/) : $DISK"
echo " Uptime   : $UPTIME"
echo "=========================================="
EOF
chmod +x /etc/profile.d/motd.sh

# 1. 安装基础依赖（不安装 tzdata 和 openssh，按需保留最小依赖）
echo "-> [1/14] 安装基础工具与 nftables 防火墙..."
apk update -q
apk add -q curl tar ca-certificates nftables

# 2. 设置主机名
echo "-> [2/14] 设置主机名为 ${HOSTNAME}..."
echo "${HOSTNAME}" > /etc/hostname
hostname -F /etc/hostname
sed -i '/127.0.1.1/d' /etc/hosts
echo "127.0.1.1 ${HOSTNAME}" >> /etc/hosts
[ "$(hostname)" = "${HOSTNAME}" ] || die "主机名未生效: $(hostname)"
grep -qx "127.0.1.1 ${HOSTNAME}" /etc/hosts || die "/etc/hosts 中没有 ${HOSTNAME}"
echo "   [通过] 主机名为 ${HOSTNAME}"

# 3. 配置防火墙（放行已配置的 SSH 端口）
echo "-> [3/14] 配置并启用 nftables 防火墙规则..."
cat > /etc/nftables.nft << EOF
#!/usr/sbin/nft -f

flush ruleset

table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;

        iifname "lo" accept
        ct state established,related accept
        ct state invalid drop
        ip protocol icmp accept

        ip protocol tcp tcp dport { ${SSH_PORT}, 443 } accept
        ip protocol udp udp dport 443 accept
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }

    chain output {
        type filter hook output priority 0; policy accept;
    }
}
EOF
chmod 600 /etc/nftables.nft
nft -c -f /etc/nftables.nft
rc-update add nftables default >/dev/null
rc-service nftables restart >/dev/null
require_running nftables
nft list chain inet filter input | grep -q "${SSH_PORT}" || die "防火墙规则里没有 SSH 端口 ${SSH_PORT}"
nft list chain inet filter input | grep -q "443" || die "防火墙规则里没有 443"
nft list chain inet filter input | grep -q "policy drop" || die "防火墙 input 不是 drop"
echo "   [通过] nftables 已加载，放行 ${SSH_PORT}/tcp 与 443"

# 4. 补充 SSH 安全配置（Port / PasswordAuthentication / KbdInteractive 已由 reinstall.sh 设置）
echo "-> [4/14] 补充 SSH 安全配置..."
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-extra-hardening.conf << EOF
PermitRootLogin prohibit-password
ChallengeResponseAuthentication no
EOF

# 确保主配置文件加载了子配置目录（通常 Alpine 默认已有）
grep -q "^Include /etc/ssh/sshd_config.d/\*.conf" /etc/ssh/sshd_config || echo "Include /etc/ssh/sshd_config.d/*.conf" >> /etc/ssh/sshd_config

# 测试并重启 SSH
if sshd -t; then
    if ! rc-service sshd restart >/dev/null 2>&1; then
        die "sshd 重启失败，请不要关闭当前会话"
    fi
    echo "   已添加 PermitRootLogin prohibit-password 和 ChallengeResponseAuthentication no"
    echo "   SSH 保持端口 ${SSH_PORT}，仅允许密钥登录。"
    sshd_t=$(sshd -T 2>/dev/null || true)
    echo "$sshd_t" | grep -q "^port ${SSH_PORT}$" || die "sshd 实际端口不是 ${SSH_PORT}"
    echo "$sshd_t" | grep -q "^permitrootlogin prohibit-password$" || die "PermitRootLogin 未生效"
    echo "$sshd_t" | grep -q "^passwordauthentication no$" || die "PasswordAuthentication 不是 no"
    if echo "$sshd_t" | grep -q "^challengeresponseauthentication "; then
        echo "$sshd_t" | grep -q "^challengeresponseauthentication no$" || die "ChallengeResponseAuthentication 未生效"
    fi
    if echo "$sshd_t" | grep -q "^kbdinteractiveauthentication "; then
        echo "$sshd_t" | grep -q "^kbdinteractiveauthentication no$" || die "KbdInteractiveAuthentication 未生效"
    fi
    require_listen tcp "${SSH_PORT}"
else
    echo "错误: SSH 配置测试失败，未修改运行中的服务。"
    exit 1
fi

# 5. 配置 512MB Swap
echo "-> [5/14] 配置 512MB Swap 防内存溢出..."
if [ ! -f /swapfile ]; then
    dd if=/dev/zero of=/swapfile bs=1M count=512 status=none
    chmod 600 /swapfile
    mkswap /swapfile >/dev/null
    swapon /swapfile
    grep -q "/swapfile" /etc/fstab || echo "/swapfile none swap sw 0 0" >> /etc/fstab
    echo "   Swap 创建并启用成功。"
else
    echo "   Swap 文件已存在，跳过创建。"
fi
if ! grep -q '^/swapfile ' /proc/swaps; then
    swapon /swapfile
fi
grep -q '^/swapfile ' /proc/swaps || die "Swap 未启用"
echo "   [通过] Swap 已启用"

# 6. 内核参数优化
echo "-> [6/14] 配置内核参数 (禁用 IPv6, swappiness=20, BBR)..."
sed -i '/vm.swappiness/d;/net.core.default_qdisc/d;/net.ipv4.tcp_congestion_control/d;/net.ipv4.tcp_rmem/d;/net.ipv4.tcp_wmem/d;/disable_ipv6/d' /etc/sysctl.conf
cat << 'SYSCTL' >> /etc/sysctl.conf
vm.swappiness = 20
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 1
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_rmem = 4096 87380 4194304
net.ipv4.tcp_wmem = 4096 65536 4194304
SYSCTL
modprobe tcp_bbr 2>/dev/null || true
modprobe sch_fq 2>/dev/null || true
sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr || die "内核没有 tcp_bbr，无法启用 BBR"
sysctl -p >/dev/null 2>&1 || true
check_sysctl() {
    got=$(sysctl -n "$1" 2>/dev/null | tr '\t' ' ' | tr -s ' ' | sed 's/^ //;s/ $//')
    if [ "$got" = "$2" ]; then
        echo "   [通过] $1 = $2"
    else
        die "$1 期望 $2，实际 ${got:-不可读}"
    fi
}
check_sysctl vm.swappiness 20
check_sysctl net.ipv6.conf.all.disable_ipv6 1
check_sysctl net.ipv6.conf.default.disable_ipv6 1
check_sysctl net.ipv6.conf.lo.disable_ipv6 1
check_sysctl net.core.default_qdisc fq
check_sysctl net.ipv4.tcp_congestion_control bbr
check_sysctl net.ipv4.tcp_rmem "4096 87380 4194304"
check_sysctl net.ipv4.tcp_wmem "4096 65536 4194304"

# 7. 常用命令别名
echo "-> [7/14] 配置常用命令别名..."
mkdir -p /etc/profile.d
cat << 'ALIASES' > /etc/profile.d/aliases.sh
alias ll='ls -al'
ALIASES
chmod 644 /etc/profile.d/aliases.sh

# 8. 下载并安装官方 Caddy sing-box Nexus
echo "-> [8/14] 下载并安装最新版 Caddy sing-box Nexus..."

echo "   正在下载 Caddy..."
curl -fsSL -o /usr/local/bin/caddy "https://caddyserver.com/api/download?os=linux&arch=${ARCH}"
chmod +x /usr/local/bin/caddy
/usr/local/bin/caddy version >/dev/null || die "caddy 无法执行"
echo "   [通过] caddy $(/usr/local/bin/caddy version | awk '{print $1}')"

echo "   正在获取 sing-box 最新版本..."
SB_TAG=$(curl -fsSL https://api.github.com/repos/SagerNet/sing-box/releases/latest | grep '"tag_name":' | sed -E 's/.*"v([^"]+)".*/\1/')
if [ -z "$SB_TAG" ]; then
    echo "错误: 获取 sing-box 最新版本号失败，请检查网络连接。"
    exit 1
fi
echo "   获取到 sing-box 最新版本: v${SB_TAG}，正在下载..."
curl -fsSL -o /tmp/sb.tar.gz "https://github.com/SagerNet/sing-box/releases/download/v${SB_TAG}/sing-box-${SB_TAG}-linux-${ARCH}-musl.tar.gz"
tar -xzf /tmp/sb.tar.gz -C /tmp/
mv /tmp/sing-box-${SB_TAG}-linux-${ARCH}-musl/sing-box /usr/local/bin/
chmod +x /usr/local/bin/sing-box
/usr/local/bin/sing-box version >/dev/null || die "sing-box 无法执行"
echo "   [通过] sing-box $(/usr/local/bin/sing-box version | head -n 1)"
rm -rf /tmp/sb.tar.gz /tmp/sing-box-*

if [ "$ARCH" != "amd64" ]; then
    echo "错误: Nexus Release 目前只有 x86_64-unknown-linux-musl 二进制，当前架构是 ${ARCH}。"
    exit 1
fi
echo "   正在获取 Nexus 最新版本..."
NEXUS_TAG=$(curl -fsSL -o /dev/null -w '%{url_effective}' https://github.com/wudixiaotie/nexus/releases/latest | sed -E 's|.*/tag/||')
if [ -z "$NEXUS_TAG" ] || [ "$NEXUS_TAG" = "https://github.com/wudixiaotie/nexus/releases/latest" ]; then
    echo "错误: 获取 Nexus 最新版本号失败，请检查网络连接。"
    exit 1
fi
echo "   获取到 Nexus 最新版本: ${NEXUS_TAG}，正在下载..."
curl -fL --retry 3 -o /usr/local/bin/nexus "https://github.com/wudixiaotie/nexus/releases/download/${NEXUS_TAG}/nexus"
chmod 755 /usr/local/bin/nexus
/usr/local/bin/nexus --help >/dev/null 2>&1 || die "下载的 nexus 无法执行"
mkdir -p /var/lib/nexus
echo "   [通过] Nexus ${NEXUS_TAG} 已安装"

# 9. 生成密钥、伪装站点与配置文件
echo "-> [9/14] 生成密钥、伪装站点与服务配置文件..."

KEYPAIR=$(sing-box generate reality-keypair)
PRIVATE_KEY=$(echo "$KEYPAIR" | awk '/PrivateKey/ {print $2}')
PUBLIC_KEY=$(echo "$KEYPAIR" | awk '/PublicKey/ {print $2}')

SHORT_ID=$(sing-box generate rand 8 --hex)

UUID_XIAOTIE=$(sing-box generate uuid)
UUID_YIFEI=$(sing-box generate uuid)

gen_pass() {
    tr -dc 'A-Za-z0-9@#' < /dev/urandom | head -c 32; echo
}

PASS_XIAOTIE=$(gen_pass)
PASS_YIFEI=$(gen_pass)
OBFS_PASSWORD=$(gen_pass)

[ -n "$PRIVATE_KEY" ] || die "Reality 私钥为空"
[ -n "$PUBLIC_KEY" ] || die "Reality 公钥为空"
echo "$SHORT_ID" | grep -qE '^[0-9a-fA-F]{16}$' || die "Short ID 异常: ${SHORT_ID:-空}"
echo "$UUID_XIAOTIE" | grep -qE '^[0-9a-fA-F-]{36}$' || die "UUID (alice) 异常"
echo "$UUID_YIFEI" | grep -qE '^[0-9a-fA-F-]{36}$' || die "UUID (bob) 异常"
[ "${#PASS_XIAOTIE}" -eq 32 ] || die "HY2 密码 (alice) 生成失败"
[ "${#PASS_YIFEI}" -eq 32 ] || die "HY2 密码 (bob) 生成失败"
[ "${#OBFS_PASSWORD}" -eq 32 ] || die "HY2 混淆密码生成失败"
echo "   [通过] Reality / HY2 密钥已生成"

HY2_PASS_XIAOTIE="alice:${PASS_XIAOTIE}"
HY2_PASS_YIFEI="bob:${PASS_YIFEI}"

MASQ_DIR="/var/www/${DOMAIN}"
mkdir -p "$MASQ_DIR"
echo "<html><body><h1>Service is running.</h1></body></html>" > "$MASQ_DIR/index.html"
mkdir -p "${MASQ_DIR}/nexus"
curl -fsSL -o "${MASQ_DIR}/nexus/index.html" "https://raw.githubusercontent.com/wudixiaotie/nexus/${NEXUS_TAG}/web/index.html"
grep -q "const API = '/nexus/api'" "${MASQ_DIR}/nexus/index.html" || die "Nexus 页面下载失败"

# 写入 Caddyfile（使用 ${CADDY_PORT} TLS-ALPN-01，P-384 证书）
mkdir -p /etc/caddy /var/lib/caddy
cat > /etc/caddy/Caddyfile << EOF
{
	admin off
	https_port ${CADDY_PORT}
	auto_https disable_redirects
	acme_ca https://${ACME}/directory
	email wudixiaotie@users.noreply.github.com
	key_type p384
}

${DOMAIN} {
	bind 127.0.0.1
	tls {
		issuer acme {
			disable_http_challenge
			alt_tlsalpn_port ${CADDY_PORT}
		}
		key_type p384
	}
	root * ${MASQ_DIR}
	file_server

	handle /nexus/api/* {
		reverse_proxy localhost:${NEXUS_PORT}
	}
}
EOF

/usr/local/bin/caddy fmt --overwrite /etc/caddy/Caddyfile >/dev/null 2>&1 || true
/usr/local/bin/caddy validate --config /etc/caddy/Caddyfile >/dev/null
echo "   [通过] Caddyfile 校验通过"

CERT_DIR="/var/lib/caddy/certificates/${ACME}-directory/${DOMAIN}"
CERT_PATH="${CERT_DIR}/${DOMAIN}.crt"
KEY_PATH="${CERT_DIR}/${DOMAIN}.key"

mkdir -p /etc/sing-box
cat > /etc/sing-box/config.json.full << EOF
{
  "log": {
    "level": "info",
    "timestamp": true
  },
  "inbounds": [
    {
      "type": "vless",
      "tag": "vr",
      "listen": "0.0.0.0",
      "listen_port": 443,
      "users": [
        {
          "name": "alice",
          "uuid": "${UUID_XIAOTIE}",
          "flow": "xtls-rprx-vision"
        },
        {
          "name": "bob",
          "uuid": "${UUID_YIFEI}",
          "flow": "xtls-rprx-vision"
        }
      ],
      "tls": {
        "enabled": true,
        "server_name": "${DOMAIN}",
        "reality": {
          "enabled": true,
          "handshake": {
            "server": "127.0.0.1",
            "server_port": ${CADDY_PORT}
          },
          "private_key": "${PRIVATE_KEY}",
          "short_id": [
            "${SHORT_ID}"
          ]
        }
      }
    },
    {
      "type": "hysteria2",
      "tag": "hy2",
      "listen": "0.0.0.0",
      "listen_port": 443,
      "ignore_client_bandwidth": true,
      "bbr_profile": "aggressive",
      "obfs": {
        "type": "salamander",
        "password": "${OBFS_PASSWORD}"
      },
      "users": [
        {
          "name": "alice",
          "password": "${HY2_PASS_XIAOTIE}"
        },
        {
          "name": "bob",
          "password": "${HY2_PASS_YIFEI}"
        }
      ],
      "tls": {
        "enabled": true,
        "server_name": "${DOMAIN}",
        "alpn": [
          "h3"
        ],
        "certificate_path": "${CERT_PATH}",
        "key_path": "${KEY_PATH}"
      },
      "masquerade": {
        "type": "file",
        "directory": "${MASQ_DIR}"
      }
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "rules": [
      {
        "ip_is_private": true,
        "action": "reject"
      },
      {
        "ip_cidr": [
          "100.64.0.0/10",
          "192.0.0.0/24",
          "192.0.2.0/24",
          "198.18.0.0/15",
          "198.51.100.0/24",
          "203.0.113.0/24",
          "224.0.0.0/4",
          "240.0.0.0/4",
          "64:ff9b::/96",
          "64:ff9b:1::/48",
          "100::/64",
          "2001::/32",
          "2001:db8::/32",
          "2002::/16",
          "fc00::/7",
          "ff00::/8"
        ],
        "action": "reject"
      }
    ],
    "final": "direct"
  }
}
EOF
chmod 600 /etc/sing-box/config.json.full

cat > /etc/sing-box/config.json << EOF
{
  "log": {
    "level": "info",
    "timestamp": true
  },
  "inbounds": [
    {
      "type": "vless",
      "tag": "vr",
      "listen": "0.0.0.0",
      "listen_port": 443,
      "users": [],
      "tls": {
        "enabled": true,
        "server_name": "${DOMAIN}",
        "reality": {
          "enabled": true,
          "handshake": {
            "server": "127.0.0.1",
            "server_port": ${CADDY_PORT}
          },
          "private_key": "${PRIVATE_KEY}",
          "short_id": [
            "${SHORT_ID}"
          ]
        }
      }
    }
  ],
  "outbounds": [
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "rules": [
      {
        "ip_is_private": true,
        "action": "reject"
      }
    ],
    "final": "direct"
  }
}
EOF
chmod 600 /etc/sing-box/config.json
/usr/local/bin/sing-box check -c /etc/sing-box/config.json >/dev/null
echo "   [通过] sing-box 临时配置校验通过"
echo "   密钥及 Caddy / sing-box 配置文件生成完成。"

addgroup -S caddy 2>/dev/null || true
addgroup -S nexus 2>/dev/null || true
id caddy >/dev/null 2>&1 || adduser -S -D -H -h /var/lib/caddy -s /sbin/nologin -G caddy caddy
id nexus >/dev/null 2>&1 || adduser -S -D -H -h /var/lib/nexus -s /sbin/nologin -G nexus nexus
mkdir -p /var/lib/caddy /var/lib/nexus
chown -R caddy:caddy /var/lib/caddy
chown -R nexus:nexus /var/lib/nexus
touch /var/log/caddy.log /var/log/nexus.log
chown caddy:caddy /var/log/caddy.log
chown nexus:nexus /var/log/nexus.log

# 10. 注册 OpenRC 系统服务
echo "-> [10/14] 注册 Caddy 与 sing-box 为 OpenRC 系统服务..."
cat << 'RC_CADDY' > /etc/init.d/caddy
#!/sbin/openrc-run

name="caddy"
description="Caddy web server"
command="/usr/local/bin/caddy"
command_args="run --environ --config /etc/caddy/Caddyfile"
command_background="yes"
pidfile="/run/${RC_SVCNAME}.pid"
output_log="/var/log/caddy.log"
error_log="/var/log/caddy.log"
command_user="caddy:caddy"

export GOMEMLIMIT="30MiB"
export XDG_DATA_HOME="/var/lib"
export XDG_CONFIG_HOME="/etc"

depend() {
    need net
    after firewall
}
RC_CADDY
chmod +x /etc/init.d/caddy
rc-update add caddy default >/dev/null

cat << 'RC_SB' > /etc/init.d/sing-box
#!/sbin/openrc-run

name="sing-box"
description="sing-box proxy service"
command="/usr/local/bin/sing-box"
command_args="run -c /etc/sing-box/config.json"
command_background="yes"
pidfile="/run/${RC_SVCNAME}.pid"
output_log="/var/log/sing-box.log"
error_log="/var/log/sing-box.log"

export GOMEMLIMIT="90MiB"

depend() {
    need net
    after firewall
}
RC_SB
chmod +x /etc/init.d/sing-box
rc-update add sing-box default >/dev/null

cat << EOF > /etc/init.d/nexus
#!/sbin/openrc-run

name="nexus"
description="Nexus OpenAI-compatible chat server"
command="/usr/local/bin/nexus"
command_args="serve ${NEXUS_PORT}"
command_background="yes"
command_user="nexus:nexus"
directory="/var/lib/nexus"
pidfile="/run/\${RC_SVCNAME}.pid"
output_log="/var/log/nexus.log"
error_log="/var/log/nexus.log"

depend() {
    need net
    after firewall
}
EOF
chmod +x /etc/init.d/nexus
rc-update add nexus default >/dev/null
rc-update show default | grep -qw caddy || die "caddy 未加入 default 运行级别"
rc-update show default | grep -qw sing-box || die "sing-box 未加入 default 运行级别"
rc-update show default | grep -qw nexus || die "nexus 未加入 default 运行级别"
echo "   [通过] caddy、sing-box 与 nexus 已加入开机启动"

# 11. 配置日志定时清理任务
echo "-> [11/14] 配置日志定时清理任务 (Cron)..."
cat > /etc/periodic/daily/clear-logs << 'EOF'
#!/bin/sh
> /var/log/caddy.log
> /var/log/sing-box.log
> /var/log/nexus.log
EOF
chmod +x /etc/periodic/daily/clear-logs
rc-update add crond default >/dev/null
rc-service crond restart >/dev/null
require_running crond

# 12. 启动临时服务并申请 TLS 证书
echo "-> [12/14] 启动临时服务并自动申请 TLS 证书..."

rc-service caddy stop >/dev/null 2>&1 || true
rc-service sing-box stop >/dev/null 2>&1 || true
rc-service nexus stop >/dev/null 2>&1 || true

echo "   启动 Nexus (${NEXUS_TAG})..."
rc-service nexus start
sleep 2
require_running nexus
require_listen tcp "${NEXUS_PORT}"
curl -fsS "http://127.0.0.1:${NEXUS_PORT}/health" | grep -q ok || die "Nexus /health 未返回 ok"

echo "   启动 sing-box (仅 VLESS 模式)..."
rc-service sing-box start
sleep 3
require_running sing-box
require_listen tcp 443

echo "   启动 Caddy..."
rc-service caddy start
sleep 5
require_running caddy
require_listen tcp "${CADDY_PORT}"

echo "   等待证书申请成功（最长 5 分钟）..."
CERT_OK=0
for i in $(seq 1 60); do
    if [ -f "$CERT_PATH" ] && [ -f "$KEY_PATH" ] && [ -s "$CERT_PATH" ] && [ -s "$KEY_PATH" ]; then
        if grep -q "certificate obtained successfully" /var/log/caddy.log 2>/dev/null || [ $i -gt 10 ]; then
            CERT_OK=1
            echo "   证书已成功生成！"
            break
        fi
    fi
    echo "   等待中... (${i}/60)"
    sleep 5
done

if [ "$CERT_OK" -ne 1 ]; then
    echo "错误: 证书申请超时或失败，请检查 /var/log/caddy.log 和网络/DNS。"
    echo "当前服务保持运行（仅 VLESS），可手动排查后切换配置。"
    exit 1
fi

# 13. 切换到完整配置（启用 HY2）并重启 sing-box
echo "-> [13/14] 切换到完整配置（启用 Hysteria2）并重启 sing-box..."
mv /etc/sing-box/config.json.full /etc/sing-box/config.json
chmod 600 /etc/sing-box/config.json
/usr/local/bin/sing-box check -c /etc/sing-box/config.json >/dev/null
echo "   [通过] sing-box 完整配置校验通过"
rc-service sing-box restart
sleep 3
require_running sing-box
require_listen tcp 443
require_listen udp 443

# 14. 后量子相关验证
echo "-> [14/14] 后量子相关验证..."
echo ""
echo "========== 后量子相关验证 =========="

CERT_IS_P384=0
KE_IS_PQ=0

# 验证证书是否为 P-384
echo "-> 检查证书密钥类型..."
if [ -f "$CERT_PATH" ]; then
    CERT_INFO=$(openssl x509 -in "$CERT_PATH" -noout -text 2>/dev/null | grep -E "Public Key Algorithm|Public-Key:|ASN1 OID|NIST CURVE" || true)
    if echo "$CERT_INFO" | grep -q "secp384r1\|P-384\|384 bit"; then
        echo "   [通过] 证书为 P-384 (secp384r1)"
        echo "$CERT_INFO" | sed 's/^/   /'
        CERT_IS_P384=1
    else
        echo "   [警告] 证书不是 P-384，当前信息："
        echo "$CERT_INFO" | sed 's/^/   /'
    fi
else
    echo "   [失败] 未找到证书文件"
fi

# 用 curl 验证本机 Caddy 是否协商了 x25519mlkem768
echo ""
echo "-> 使用 curl 检测本机 Caddy 密钥交换（127.0.0.1:${CADDY_PORT}）..."
if command -v curl >/dev/null 2>&1; then
    CURL_RESULT=$(timeout 8 curl -v --curves X25519MLKEM768 \
        --resolve "${DOMAIN}:${CADDY_PORT}:127.0.0.1" \
        "https://${DOMAIN}:${CADDY_PORT}/" 2>&1 || true)

    if echo "$CURL_RESULT" | grep -q "X25519MLKEM768"; then
        echo "   [通过] curl 成功协商 x25519mlkem768"
        echo "$CURL_RESULT" | grep -E "SSL connection|ALPN|subject:|issuer:" | sed 's/^/   /'
        KE_IS_PQ=1
    else
        echo "   [未检测到] 本次握手未使用 x25519mlkem768"
        echo "   （可能是系统 curl/OpenSSL 版本较旧，或不支持该组）"
        echo "$CURL_RESULT" | grep -E "SSL connection|TLSv|subject:" | head -5 | sed 's/^/   /'
    fi
else
    echo "   [跳过] 系统未安装 curl"
fi

echo "=========================================="
if [ "$CERT_IS_P384" -eq 1 ] && [ "$KE_IS_PQ" -eq 1 ]; then
    POST_QUANTUM_CRYPT="证书为 P-384，且本机 Caddy 成功协商了 x25519mlkem768"
elif [ "$CERT_IS_P384" -eq 1 ]; then
    POST_QUANTUM_CRYPT="证书为 P-384，但本次未检测到 x25519mlkem768 协商（可能是客户端限制）"
elif [ "$KE_IS_PQ" -eq 1 ]; then
    POST_QUANTUM_CRYPT="密钥交换协商了 x25519mlkem768，但证书不是 P-384"
else
    POST_QUANTUM_CRYPT="未确认证书为 P-384，也未检测到 x25519mlkem768 协商，请检查上方输出"
fi

echo ""
echo "=========================================="
echo " 部署全部完成！服务已启动"
echo "=========================================="
echo "1. 当前主机名:            $(hostname)"
echo "2. 域名:                  ${DOMAIN}"
echo "3. SSH 端口:              ${SSH_PORT} (已禁用密码登录，仅允许密钥)"
echo "4. 防火墙状态:            nftables 已启用 (仅放行 IPv4 ${SSH_PORT}/tcp, 443/tcp, 443/udp)"
echo "5. Caddy 配置文件:        /etc/caddy/Caddyfile"
echo "6. sing-box 配置文件:     /etc/sing-box/config.json (完整含 HY2)"
echo "7. 后量子:               ${POST_QUANTUM_CRYPT}"
echo "8. 内核:                  bbr / fq，swappiness=20，IPv6 已禁用"
echo "9. Nexus:                 ${NEXUS_TAG}  用户 nexus  127.0.0.1:${NEXUS_PORT}"
echo "   页面:                  https://${DOMAIN}/nexus/"
echo ""
echo "========== 重要：客户端配置信息 =========="
echo "Public Key : ${PUBLIC_KEY}"
echo "Short ID   : ${SHORT_ID}"
echo "UUID (XT)  : ${UUID_XIAOTIE}"
echo "UUID (YF)  : ${UUID_YIFEI}"
echo "HY2 (XT)   : ${HY2_PASS_XIAOTIE}"
echo "HY2 (YF)   : ${HY2_PASS_YIFEI}"
echo "HY2 Obfs   : ${OBFS_PASSWORD}"
echo "证书路径   : ${CERT_PATH}"
echo ""
echo "注意: 请务必保持当前终端连接，另开一个新终端测试 ssh -p ${SSH_PORT} root@<IP> 登录成功后再退出！"
