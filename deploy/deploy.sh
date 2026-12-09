#!/bin/sh
# Alpine / OpenRC 部署。只安装本仓库的 nexus（VLESS Reality + Hysteria2 + ACME）。
# 不再安装 sing-box、Caddy，也不再安装旧的 nexus 聊天服务。
#
# 用法: ./deploy.sh <名字> <上行带宽> <下行带宽> [--force]
# 例如: ./deploy.sh node1 100mbit 100mbit
# 主机名 vps-<名字>，域名 <域名>。
# 带宽是整台机器的上限：上行是客户端到 nexus，下行是 nexus 到客户端。
# 整数单位是字节/秒；kbit / mbit / gbit（以及 kbps / mbps / gbps）是十进制比特/秒。
# 已有的 Reality 密钥和用户不会重新生成，除非加上 --force。
# SSH 端口由 reinstall.sh 配好，本脚本自动检测。
set -e
unset CDPATH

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

FORCE=0
VPS_NAME=""
BW_UP=""
BW_DOWN=""
for arg in "$@"; do
    case "$arg" in
        --force) FORCE=1 ;;
        -*) die "未知参数 ${arg}" ;;
        *)
            if [ -z "$VPS_NAME" ]; then
                VPS_NAME="$arg"
            elif [ -z "$BW_UP" ]; then
                BW_UP="$arg"
            elif [ -z "$BW_DOWN" ]; then
                BW_DOWN="$arg"
            else
                die "多余参数 ${arg}"
            fi
            ;;
    esac
done

if [ -z "$VPS_NAME" ]; then
    die "用法: $0 <名字> <上行带宽> <下行带宽> [--force]"
fi
echo "$VPS_NAME" | grep -qE '^[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?$' || die "名字只能是小写字母、数字和连字符"

if [ -z "$BW_UP" ] || [ -z "$BW_DOWN" ]; then
    if [ -t 0 ]; then
        printf "上行带宽 (例如 100mbit): "
        read -r BW_UP
        printf "下行带宽 (例如 100mbit): "
        read -r BW_DOWN
    fi
fi
if [ -z "$BW_UP" ] || [ -z "$BW_DOWN" ]; then
    die "必须提供带宽: $0 <名字> <上行带宽> <下行带宽>"
fi

SSH_PORT=$(grep -E '^Port[[:space:]]+[0-9]+' /etc/ssh/sshd_config.d/01-port.conf 2>/dev/null | awk '{print $2}')
if [ -z "$SSH_PORT" ]; then
    SSH_PORT=$(sshd -T 2>/dev/null | awk '/^port / {print $2}')
fi
if [ -z "$SSH_PORT" ] || ! echo "$SSH_PORT" | grep -qE '^[0-9]+$'; then
    echo "错误: 无法检测到有效的 SSH 端口！请确认已使用 reinstall.sh --ssh-port 完成系统安装。"
    exit 1
fi
echo "检测到 SSH 端口: ${SSH_PORT}"

HOSTNAME="vps-${VPS_NAME}"
DOMAIN="${DOMAIN}"
ACME_EMAIL="${NEXUS_ACME_EMAIL:-wudixiaotie@users.noreply.github.com}"
ACME_DIRECTORY="https://acme-v02.api.letsencrypt.org/directory"
DB="/var/lib/nexus/nexus.db"
NEXUS="/usr/local/bin/nexus"

echo "=========================================="
echo " 开始部署 Alpine nexus"
echo " 主机名  : ${HOSTNAME}"
echo " 域名    : ${DOMAIN}"
echo " SSH端口 : ${SSH_PORT}"
echo " 带宽    : 上行 ${BW_UP}  下行 ${BW_DOWN}"
echo "=========================================="

if [ "$(id -u)" -ne 0 ]; then
    echo "错误: 请使用 root 账户运行此脚本！"
    exit 1
fi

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
echo "-> [0/11] 设置新的登录欢迎界面..."
: > /etc/motd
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

# 1. 安装基础依赖
echo "-> [1/11] 安装基础工具、nftables 与 chrony..."
apk update -q
apk add -q curl ca-certificates nftables chrony
# chrony：Reality 的时间戳和 ACME 都要求时钟正确。
if [ -x /etc/init.d/chronyd ]; then
    rc-update add chronyd default >/dev/null
    rc-service chronyd start >/dev/null 2>&1 || rc-service chronyd restart >/dev/null
fi

# 2. 设置主机名
echo "-> [2/11] 设置主机名为 ${HOSTNAME}..."
echo "${HOSTNAME}" > /etc/hostname
hostname -F /etc/hostname
sed -i '/127.0.1.1/d' /etc/hosts
echo "127.0.1.1 ${HOSTNAME}" >> /etc/hosts
[ "$(hostname)" = "${HOSTNAME}" ] || die "主机名未生效: $(hostname)"
grep -qx "127.0.1.1 ${HOSTNAME}" /etc/hosts || die "/etc/hosts 中没有 ${HOSTNAME}"
echo "   [通过] 主机名为 ${HOSTNAME}"

# 3. 配置防火墙
echo "-> [3/11] 配置并启用 nftables 防火墙规则..."
# 只放行 SSH/tcp、443/tcp、443/udp。IPv6 邻居发现必须放行，否则出站 AAAA 会坏掉。
# 不再把 IPv6 协议栈整个关掉：ACME 和 DNS 可能走到 IPv6。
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
        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, echo-reply, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept

        ip protocol tcp tcp dport { ${SSH_PORT}, 443 } accept
        ip6 nexthdr tcp tcp dport { ${SSH_PORT}, 443 } accept
        ip protocol udp udp dport 443 accept
        ip6 nexthdr udp udp dport 443 accept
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
echo "   [通过] nftables 已加载，放行 ${SSH_PORT}/tcp 与 443/tcp、443/udp"

# 4. 补充 SSH 安全配置
echo "-> [4/11] 补充 SSH 安全配置..."
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-extra-hardening.conf << EOF
PermitRootLogin prohibit-password
ChallengeResponseAuthentication no
EOF

grep -q "^Include /etc/ssh/sshd_config.d/\*.conf" /etc/ssh/sshd_config || echo "Include /etc/ssh/sshd_config.d/*.conf" >> /etc/ssh/sshd_config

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
echo "-> [5/11] 配置 512MB Swap 防内存溢出..."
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

# 6. 内核参数
echo "-> [6/11] 配置内核参数 (swappiness=20, fq, BBR)..."
# 去掉的项：
# - 禁用 IPv6。证书申请和域名解析可能用到 IPv6，协议栈保持打开，防火墙只放行邻居发现。
# - 不把 net.core.rmem_max / wmem_max 写进 sysctl。正确性不依赖内核调参。
#   进程自己申请约 7 MiB 的 UDP 缓冲；内核拒绝时打一条警告，和 quic-go 一样。
sed -i '/vm.swappiness/d;/net.core.default_qdisc/d;/net.ipv4.tcp_congestion_control/d;/net.ipv4.tcp_rmem/d;/net.ipv4.tcp_wmem/d;/disable_ipv6/d' /etc/sysctl.conf
cat << 'SYSCTL' >> /etc/sysctl.conf
vm.swappiness = 20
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
check_sysctl net.core.default_qdisc fq
check_sysctl net.ipv4.tcp_congestion_control bbr
check_sysctl net.ipv4.tcp_rmem "4096 87380 4194304"
check_sysctl net.ipv4.tcp_wmem "4096 65536 4194304"

# 7. 常用命令别名
echo "-> [7/11] 配置常用命令别名..."
mkdir -p /etc/profile.d
cat << 'ALIASES' > /etc/profile.d/aliases.sh
alias ll='ls -al'
ALIASES
chmod 644 /etc/profile.d/aliases.sh
# 日志：旧脚本每天截断 caddy、sing-box 和旧 nexus 的日志。
# 现在只有 /var/log/nexus.log，进程自己在 32 MiB 时轮转为 nexus.log.1。
# 再装一条每天清空的 cron 会把这份日志丢掉，所以不安装。

# 8. 下载官方静态二进制并安装 OpenRC
echo "-> [8/11] 下载并校验 nexus ${ARCH}..."
NEXUS_TAG=$(curl -fsSL -o /dev/null -w '%{url_effective}' https://github.com/wudixiaotie/nexus/releases/latest | sed -E 's|.*/tag/||')
if [ -z "$NEXUS_TAG" ] || [ "$NEXUS_TAG" = "https://github.com/wudixiaotie/nexus/releases/latest" ]; then
    echo "错误: 获取 Nexus 最新版本号失败，请检查网络连接。"
    exit 1
fi
ASSET="nexus-linux-${ARCH}"
echo "   获取到 Nexus 最新版本: ${NEXUS_TAG}，正在下载 ${ASSET}..."
curl -fL --retry 3 -o "/tmp/${ASSET}" "https://github.com/wudixiaotie/nexus/releases/download/${NEXUS_TAG}/${ASSET}"
curl -fL --retry 3 -o /tmp/SHA256SUMS "https://github.com/wudixiaotie/nexus/releases/download/${NEXUS_TAG}/SHA256SUMS"
grep -E "^[0-9a-f]{64}  ${ASSET}$" /tmp/SHA256SUMS > /tmp/nexus.sha256 || die "SHA256SUMS 里没有 ${ASSET}"
(
    cd /tmp
    sha256sum -c nexus.sha256
) || die "校验失败"
mv "/tmp/${ASSET}" "$NEXUS"
chmod 755 "$NEXUS"
"$NEXUS" -h >/dev/null || die "nexus 无法执行"
echo "   [通过] Nexus ${NEXUS_TAG} 已安装"

mkdir -p /var/lib/nexus
# busybox adduser -S 不会建同名组（默认进 nogroup），先建组再把用户放进去。
if ! grep -q '^nexus:' /etc/group; then
    addgroup -S nexus
fi
if ! grep -q '^nexus:' /etc/passwd; then
    adduser -S -D -H -s /sbin/nologin -h /var/lib/nexus -G nexus nexus
elif [ "$(id -gn nexus)" != "nexus" ]; then
    # 旧版脚本建的用户在 nogroup 里，改成 nexus 组。
    deluser nexus
    adduser -S -D -H -s /sbin/nologin -h /var/lib/nexus -G nexus nexus
fi
chmod 700 /var/lib/nexus
chown nexus:nexus /var/lib/nexus
touch /var/log/nexus.log
chown nexus:nexus /var/log/nexus.log
chmod 640 /var/log/nexus.log

SCRIPT_DIR=$(cd -- "$(dirname "$0")" && pwd)
if [ -f "${SCRIPT_DIR}/nexus.openrc" ]; then
    cp "${SCRIPT_DIR}/nexus.openrc" /etc/init.d/nexus
else
    curl -fsSL -o /etc/init.d/nexus "https://raw.githubusercontent.com/wudixiaotie/nexus/${NEXUS_TAG}/deploy/nexus.openrc"
fi
chmod 755 /etc/init.d/nexus
grep -q '/usr/local/bin/nexus' /etc/init.d/nexus || die "OpenRC 服务文件不对"
# Alpine 3.19+ OpenRC 会读 capabilities=。更老的版本没有这个变量，改给二进制 setcap。
OPENRC_SH=""
for f in /lib/rc/sh/openrc-run.sh /usr/libexec/rc/sh/openrc-run.sh /usr/share/openrc/support/sh/openrc-run.sh; do
    if [ -f "$f" ]; then
        OPENRC_SH="$f"
        break
    fi
done
if [ -n "$OPENRC_SH" ] && grep -q 'capabilities' "$OPENRC_SH"; then
    echo "   [通过] OpenRC 支持 capabilities，SO_RCVBUFFORCE 由服务环境授予"
else
    echo "   OpenRC 未声明 capabilities，改用 setcap"
    apk add -q libcap
    setcap cap_net_admin,cap_net_bind_service+ep "$NEXUS" || die "setcap 失败"
    echo "   [通过] setcap cap_net_admin,cap_net_bind_service"
fi

# 9. 只通过 nexus config 写入配置
echo "-> [9/11] 写入域名、带宽、ACME 与用户..."
own_db() {
    if [ -f "$DB" ]; then
        chown nexus:nexus "$DB"
        chmod 600 "$DB"
    fi
}
cfg() {
    "$NEXUS" --db "$DB" config "$@"
    own_db
}
cfg set domain "$DOMAIN"
cfg set bandwidth "$BW_UP" "$BW_DOWN"
cfg set acme-email "$ACME_EMAIL"
cfg set acme-directory "$ACME_DIRECTORY"
if [ "$FORCE" -eq 1 ]; then
    cfg gen reality --force
else
    cfg gen reality
fi
for user in alice bob; do
    if [ "$FORCE" -eq 1 ]; then
        cfg gen user "$user" --force
    elif cfg show | grep -q "^user ${user} "; then
        echo "   用户 ${user} 已存在，跳过（需要新密钥请加 --force）"
    else
        cfg add user "$user"
    fi
done
cfg check >/dev/null || die "配置不完整"
echo "   [通过] 配置已写入 ${DB}"

# 10. 启动并等待 TLS-ALPN-01 证书
echo "-> [10/11] 启动 nexus 并等待证书..."
rc-update add nexus default >/dev/null
if rc-service nexus status >/dev/null 2>&1; then
    rc-service nexus restart >/dev/null
else
    rc-service nexus start >/dev/null
fi
sleep 2
require_running nexus
require_listen tcp 443

i=0
CERT_OK=0
while [ "$i" -lt 60 ]; do
    if cfg show | grep -q '^cert not_before '; then
        CERT_OK=1
        break
    fi
    i=$((i + 1))
    sleep 5
done
if [ "$CERT_OK" -ne 1 ]; then
    echo "错误: 证书申请超时。请看 /var/log/nexus.log，确认 ${DOMAIN} 已解析到本机并且 443 从公网可达。"
    exit 1
fi
echo "   [通过] 证书已写入（TLS-ALPN-01）"
require_listen udp 443
curl -fsS --retry 2 --resolve "${DOMAIN}:443:127.0.0.1" "https://${DOMAIN}/" | grep -q Notes \
    || die "回落页未通过 HTTPS 返回"
echo "   [通过] https://${DOMAIN}/ 回落页"

# 11. 汇总
echo "-> [11/11] 完成"
echo ""
echo "=========================================="
echo " 部署全部完成！服务已启动"
echo "=========================================="
echo "1. 当前主机名:            $(hostname)"
echo "2. 域名:                  ${DOMAIN}"
echo "3. SSH 端口:              ${SSH_PORT} (已禁用密码登录，仅允许密钥)"
echo "4. 防火墙状态:            nftables 已启用 (仅放行 ${SSH_PORT}/tcp, 443/tcp, 443/udp)"
echo "5. 内核:                  bbr / fq，swappiness=20（未禁用 IPv6）"
echo "6. Nexus:                 ${NEXUS_TAG}  用户 nexus  ${DB}"
echo "7. 带宽:                  上行 ${BW_UP}  下行 ${BW_DOWN}"
echo "8. 混淆:                  不支持 Hysteria2 salamander。旧脚本的 obfs 密码不再使用，链接里不要加 obfs。"
echo ""
echo "========== 客户端配置（含密钥） =========="
cfg show --reveal
echo ""
echo "注意: 请务必保持当前终端连接，另开一个新终端测试 ssh -p ${SSH_PORT} root@<IP> 登录成功后再退出！"
