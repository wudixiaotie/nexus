#!/usr/bin/env bash
# Ubuntu / systemd 部署，是 deploy.sh（Alpine / OpenRC）的对应版本。
# 只安装本仓库的 nexus（VLESS Reality + Hysteria2 + ACME）。
# 只面向刚装好的 Ubuntu（22.04 / 24.04 及以后）：不做旧安装的迁移或修复。
#
# 用法: bash deploy_ubuntu.sh
# 没有命令行参数，脚本在终端里依次询问，每一项都带格式示例：
#   名字（主机名 vps-<名字>）、完整域名（须已解析到本机）、上行带宽、下行带宽、
#   用户名（至少一个，多个用空格分隔）、ACME 邮箱（可选，直接回车跳过）。
# nexus 至少需要一个用户才能启动；之后可用 nexus config add user <名字> 再添加。
# 带宽是整台机器的上限：上行是客户端到 nexus，下行是 nexus 到客户端。
# 整数单位是字节/秒；kbit / mbit / gbit（以及 kbps / mbps / gbps）是十进制比特/秒。
# SSH 端口自动检测（sshd -T），不改动端口。
# 服务是 /etc/systemd/system/nexus.service。注意：nexus upgrade 目前只会用
# rc-service（OpenRC）重启服务，在 Ubuntu 上替换二进制后要自己 systemctl restart nexus。
set -euo pipefail
unset CDPATH

die() {
    echo "错误: $*"
    exit 1
}

require_running() {
    if systemctl is-active --quiet "$1"; then
        echo "   [通过] $1 正在运行"
    else
        die "$1 未在运行"
    fi
}

require_listen() {
    proto="$1"
    port="$2"
    if [ "$proto" = "tcp" ]; then
        ss -Hltn | awk '{print $4}' | grep -qE ":${port}$" || die "TCP ${port} 未监听"
    else
        ss -Hlun | awk '{print $4}' | grep -qE ":${port}$" || die "UDP ${port} 未监听"
    fi
    echo "   [通过] ${proto}/${port} 正在监听"
}

[ "$#" -eq 0 ] || die "本脚本不接受参数，直接运行 bash $0，按提示逐项输入"

if [ "$(id -u)" -ne 0 ]; then
    die "请使用 root 账户运行此脚本（例如 sudo bash $0）！"
fi

# 只面向 Ubuntu（以及同类的 Debian），并且必须由 systemd 管理。
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
else
    die "读不到 /etc/os-release，无法确认系统"
fi
case " ${ID:-} ${ID_LIKE:-} " in
    *" ubuntu "*|*" debian "*) ;;
    *) die "本脚本只适用于 Ubuntu / Debian，当前系统是 ${PRETTY_NAME:-未知}（Alpine 请用 deploy.sh）" ;;
esac
[ -d /run/systemd/system ] || die "没有检测到 systemd（/run/systemd/system 不存在），本脚本只适用于 systemd 的 Ubuntu"

# 逐项在终端里询问；没有终端（例如 curl ... | sudo bash）时从 /dev/tty 读。
ask() {
    # ask <变量名> <提示>
    if [ -t 0 ]; then
        printf "%s: " "$2"
        read -r reply || reply=""
    elif { : </dev/tty; } 2>/dev/null; then
        printf "%s: " "$2" >/dev/tty
        read -r reply </dev/tty || reply=""
    else
        die "需要在终端里运行，按提示逐项输入"
    fi
    printf -v "$1" '%s' "$reply"
}
need() {
    [ -n "$1" ] || die "$2不能为空"
}
ask VPS_NAME "1/6 名字，将作为主机名 vps-<名字> (例如 node1)"
need "$VPS_NAME" "名字"
ask DOMAIN "2/6 完整域名，须已解析到本机 (例如 proxy.example.com)"
need "$DOMAIN" "域名"
ask BW_UP "3/6 上行带宽，客户端到 nexus (例如 100mbit)"
need "$BW_UP" "上行带宽"
ask BW_DOWN "4/6 下行带宽，nexus 到客户端 (例如 100mbit)"
need "$BW_DOWN" "下行带宽"
ask USERS "5/6 用户名，多个用空格分隔 (例如 alice bob)"
ask ACME_EMAIL "6/6 ACME 邮箱，可选，直接回车跳过 (例如 admin@example.com)"

echo "$VPS_NAME" | grep -qE '^[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?$' || die "名字只能是小写字母、数字和连字符"

# 域名：转小写，去掉末尾的点；至少两段，每段为字母数字和内部连字符，末段为字母。
DOMAIN=$(printf '%s' "$DOMAIN" | tr 'A-Z' 'a-z' | sed 's/\.$//')
echo "$DOMAIN" | grep -qE '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$' \
    || die "域名格式不对: ${DOMAIN}（要完整域名，例如 proxy.example.com）"
[ "${#DOMAIN}" -le 253 ] || die "域名太长: ${DOMAIN}"

# 用户名：与 nexus 的规则一致（字母、数字、下划线、连字符，最长 32 个字符）。
USERS=$(printf '%s' "$USERS" | tr ',' ' ')
[ -n "$(printf '%s' "$USERS" | tr -d ' \t')" ] || die "至少需要一个用户名 (例如 alice bob)"
for u in $USERS; do
    echo "$u" | grep -qE '^[A-Za-z0-9_-]{1,32}$' || die "用户名不合法: ${u}（字母、数字、下划线、连字符，最长 32 个字符）"
done

# ACME 邮箱可选：留空就不登记邮箱。
if [ -n "$ACME_EMAIL" ]; then
    echo "$ACME_EMAIL" | grep -qE '^[^@[:space:]"\\]+@[^@[:space:]"\\]+\.[^@[:space:]"\\]+$' \
        || die "ACME 邮箱格式不对: ${ACME_EMAIL} (例如 admin@example.com)"
fi

HOSTNAME="vps-${VPS_NAME}"
ACME_DIRECTORY="https://acme-v02.api.letsencrypt.org/directory"
DB="/var/lib/nexus/nexus.db"
NEXUS="/usr/local/bin/nexus"

if [ ! -s /root/.ssh/authorized_keys ]; then
    echo "错误: 未检测到 /root/.ssh/authorized_keys 或文件为空！"
    echo "为防止禁用密码登录后彻底失去服务器控制权，请先配置 SSH 公钥后再运行此脚本。"
    exit 1
fi

ARCH=$(uname -m)
case "$ARCH" in
    x86_64)  ARCH="amd64" ;;
    aarch64) ARCH="arm64" ;;
    *) die "不支持的 CPU 架构 $ARCH" ;;
esac

# 1. 安装基础依赖
echo "-> [1/11] 安装基础工具、nftables 与 chrony..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl ca-certificates nftables chrony iproute2 >/dev/null
# chrony：Reality 的时间戳和 ACME 都要求时钟正确。
systemctl enable --now chrony >/dev/null 2>&1 || systemctl restart chrony >/dev/null 2>&1 || true

# SSH 端口：自动检测，不改动。
SSH_PORT=$(sshd -T 2>/dev/null | awk 'tolower($1) == "port" {print $2; exit}')
if [ -z "$SSH_PORT" ]; then
    SSH_PORT=$( { grep -rhoiE '^[[:space:]]*Port[[:space:]]+[0-9]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d 2>/dev/null || true; } | awk '{print $2; exit}')
fi
[ -n "$SSH_PORT" ] || SSH_PORT=22
echo "$SSH_PORT" | grep -qE '^[0-9]+$' || die "无法检测到有效的 SSH 端口"
echo "检测到 SSH 端口: ${SSH_PORT}"

echo "=========================================="
echo " 开始部署 Ubuntu nexus"
echo " 系统    : ${PRETTY_NAME:-Ubuntu}"
echo " 主机名  : ${HOSTNAME}"
echo " 域名    : ${DOMAIN}"
echo " SSH端口 : ${SSH_PORT}"
echo " 带宽    : 上行 ${BW_UP}  下行 ${BW_DOWN}"
echo "=========================================="
echo "-> 检测到系统架构: linux-$ARCH"

# 0. 设置登录欢迎界面
echo "-> [0/11] 设置新的登录欢迎界面..."
# Ubuntu 的 SSH 登录欢迎词由 PAM 运行 /etc/update-motd.d/* 生成，静态 /etc/motd 也会被显示。
# 关掉系统自带的欢迎脚本，只留我们自己的。
: > /etc/motd
if [ -d /etc/update-motd.d ]; then
    chmod -x /etc/update-motd.d/* 2>/dev/null || true
fi
mkdir -p /etc/update-motd.d
cat << 'EOF' > /etc/update-motd.d/00-nexus
#!/bin/sh
# 默认路由所在网卡的 IPv4（网卡不一定叫 eth0）。
IF=$(ip -4 route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
IP=$(ip -4 addr show dev "$IF" 2>/dev/null | awk '/inet / {print $2; exit}' | cut -d/ -f1)
UPTIME=$(uptime -p 2>/dev/null | sed 's/^up //')
MEM=$(free -m | awk '/Mem:/ {printf "%s/%sMB", $3, $2}')
DISK=$(df -h / | awk 'NR==2 {printf "%s/%s (%s)", $3, $2, $5}')

echo "=========================================="
echo " Welcome to $(. /etc/os-release; echo "$PRETTY_NAME")!"
echo "------------------------------------------"
echo " Hostname : $(hostname)"
echo " IP Addr  : ${IP:-Unknown}"
echo " Memory   : $MEM"
echo " Disk (/) : $DISK"
echo " Uptime   : ${UPTIME:-Unknown}"
echo " Nexus    : $(systemctl is-active nexus 2>/dev/null || true)"
echo "=========================================="
EOF
chmod 755 /etc/update-motd.d/00-nexus
# 关掉每日 motd 新闻，避免它再往欢迎词里加内容。
if [ -f /etc/default/motd-news ]; then
    sed -i 's/^ENABLED=.*/ENABLED=0/' /etc/default/motd-news
fi
echo "   [通过] 登录欢迎界面已设置"

# 2. 设置主机名
echo "-> [2/11] 设置主机名为 ${HOSTNAME}..."
hostnamectl set-hostname "${HOSTNAME}" 2>/dev/null || { echo "${HOSTNAME}" > /etc/hostname; hostname "${HOSTNAME}"; }
sed -i '/127.0.1.1/d' /etc/hosts
echo "127.0.1.1 ${HOSTNAME}" >> /etc/hosts
[ "$(hostname)" = "${HOSTNAME}" ] || die "主机名未生效: $(hostname)"
grep -qx "127.0.1.1 ${HOSTNAME}" /etc/hosts || die "/etc/hosts 中没有 ${HOSTNAME}"
echo "   [通过] 主机名为 ${HOSTNAME}"

# 3. 配置防火墙
echo "-> [3/11] 配置并启用 nftables 防火墙规则..."
# 只放行 SSH/tcp、443/tcp、443/udp。IPv6 邻居发现必须放行，否则出站 AAAA 会坏掉。
# 不把 IPv6 协议栈整个关掉：ACME 和域名解析可能走到 IPv6。
# Ubuntu 若启用了 ufw，它会在开机时覆盖规则，先停用。
if command -v ufw >/dev/null 2>&1; then
    ufw --force disable >/dev/null 2>&1 || true
    systemctl disable --now ufw >/dev/null 2>&1 || true
fi
cat > /etc/nftables.conf << EOF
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
chmod 600 /etc/nftables.conf
nft -c -f /etc/nftables.conf
systemctl enable nftables >/dev/null 2>&1
systemctl restart nftables
require_running nftables
nft list chain inet filter input | grep -q "${SSH_PORT}" || die "防火墙规则里没有 SSH 端口 ${SSH_PORT}"
nft list chain inet filter input | grep -q "443" || die "防火墙规则里没有 443"
nft list chain inet filter input | grep -q "policy drop" || die "防火墙 input 不是 drop"
echo "   [通过] nftables 已加载，放行 ${SSH_PORT}/tcp 与 443/tcp、443/udp"

# 4. 补充 SSH 安全配置
echo "-> [4/11] 补充 SSH 安全配置..."
mkdir -p /etc/ssh/sshd_config.d
# sshd 取先读到的值，Include 在主配置开头，所以文件名用 00- 排在 cloud-init 的 50-*.conf 前面。
cat > /etc/ssh/sshd_config.d/00-nexus-hardening.conf << 'EOF'
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
EOF
grep -qE '^Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config \
    || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config

# Ubuntu 的服务名是 ssh（旧版是 sshd）。
SSH_SVC=ssh
systemctl list-unit-files ssh.service 2>/dev/null | grep -q '^ssh\.service' || SSH_SVC=sshd

if sshd -t; then
    # 先 reload；不行再 restart。reload 不会断开当前会话。
    if ! systemctl reload "$SSH_SVC" >/dev/null 2>&1; then
        systemctl restart "$SSH_SVC" >/dev/null 2>&1 || die "ssh 服务重载失败，请不要关闭当前会话"
    fi
    echo "   已设置 PermitRootLogin prohibit-password、PasswordAuthentication no、KbdInteractiveAuthentication no"
    echo "   SSH 保持端口 ${SSH_PORT}，仅允许密钥登录。"
    sshd_t=$(sshd -T 2>/dev/null || true)
    echo "$sshd_t" | grep -qi "^port ${SSH_PORT}$" || die "sshd 实际端口不是 ${SSH_PORT}"
    echo "$sshd_t" | grep -qi "^permitrootlogin prohibit-password$" || die "PermitRootLogin 未生效"
    echo "$sshd_t" | grep -qi "^passwordauthentication no$" || die "PasswordAuthentication 不是 no"
    if echo "$sshd_t" | grep -qi "^kbdinteractiveauthentication "; then
        echo "$sshd_t" | grep -qi "^kbdinteractiveauthentication no$" || die "KbdInteractiveAuthentication 未生效"
    fi
    require_listen tcp "${SSH_PORT}"
else
    echo "错误: SSH 配置测试失败，未修改运行中的服务。"
    exit 1
fi

# 5. 配置 512MB Swap
echo "-> [5/11] 配置 512MB Swap 防内存溢出..."
if [ ! -f /swapfile ]; then
    # 已经有别的交换空间（部分云主机自带）就不再创建。
    if [ -n "$(swapon --noheadings --show 2>/dev/null)" ]; then
        echo "   已有交换空间，跳过创建。"
    else
        dd if=/dev/zero of=/swapfile bs=1M count=512 status=none
        chmod 600 /swapfile
        mkswap /swapfile >/dev/null
        swapon /swapfile
        grep -q '^/swapfile ' /etc/fstab || echo "/swapfile none swap sw 0 0" >> /etc/fstab
        echo "   Swap 创建并启用成功。"
    fi
else
    echo "   Swap 文件已存在，跳过创建。"
fi
if [ -f /swapfile ] && ! grep -q '^/swapfile ' /proc/swaps; then
    swapon /swapfile
fi
if [ -n "$(swapon --noheadings --show 2>/dev/null)" ]; then
    echo "   [通过] Swap 已启用"
else
    die "Swap 未启用"
fi

# 6. 内核参数
echo "-> [6/11] 配置内核参数 (swappiness=20, fq, BBR)..."
# 单独的 drop-in 文件，整文件覆盖，重复运行结果相同。
# 不把 net.core.rmem_max / wmem_max 写进 sysctl：进程自己申请约 7 MiB 的 UDP 缓冲。
cat > /etc/sysctl.d/99-nexus.conf << 'SYSCTL'
vm.swappiness = 20
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_rmem = 4096 87380 4194304
net.ipv4.tcp_wmem = 4096 65536 4194304
SYSCTL
modprobe tcp_bbr 2>/dev/null || true
modprobe sch_fq 2>/dev/null || true
sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr || die "内核没有 tcp_bbr，无法启用 BBR"
sysctl -p /etc/sysctl.d/99-nexus.conf >/dev/null 2>&1 || true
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
cat > /etc/profile.d/aliases.sh << 'ALIASES'
alias ll='ls -al'
ALIASES
chmod 644 /etc/profile.d/aliases.sh

# 8. 下载官方静态二进制并安装 systemd 服务
echo "-> [8/11] 下载并校验 nexus ${ARCH}..."
NEXUS_TAG=$(curl -fsSL -o /dev/null -w '%{url_effective}' https://github.com/wudixiaotie/nexus/releases/latest | sed -E 's|.*/tag/||')
if [ -z "$NEXUS_TAG" ] || [ "$NEXUS_TAG" = "https://github.com/wudixiaotie/nexus/releases/latest" ]; then
    die "获取 Nexus 最新版本号失败，请检查网络连接。"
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
getent group nexus >/dev/null || groupadd --system nexus
id -u nexus >/dev/null 2>&1 || useradd --system --gid nexus --home-dir /var/lib/nexus --no-create-home --shell /usr/sbin/nologin nexus
chmod 700 /var/lib/nexus
chown nexus:nexus /var/lib/nexus
# 日志放在自己的目录里，目录归 nexus，轮转时的 rename/新建才有权限。nexus 自己轮转日志。
mkdir -p /var/log/nexus
chown nexus:nexus /var/log/nexus
chmod 750 /var/log/nexus

# 与 deploy/nexus.openrc 对应：以 nexus 用户运行，授予 CAP_NET_ADMIN（SO_RCVBUFFORCE）
# 和 CAP_NET_BIND_SERVICE（绑定 443），崩溃后自动重启，文件描述符上限 65536。
cat > /etc/systemd/system/nexus.service << 'EOF'
[Unit]
Description=VLESS Reality and Hysteria2
After=network-online.target nftables.service chrony.service
Wants=network-online.target

[Service]
Type=simple
User=nexus
Group=nexus
ExecStart=/usr/local/bin/nexus run --db /var/lib/nexus/nexus.db --log /var/log/nexus/nexus.log
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
LimitNOFILE=65536
Restart=on-failure
RestartSec=3
Environment=MIMALLOC_PURGE_DELAY=100
Environment=MIMALLOC_ARENA_EAGER_COMMIT=0

[Install]
WantedBy=multi-user.target
EOF
chmod 644 /etc/systemd/system/nexus.service
systemctl daemon-reload
echo "   [通过] systemd 服务 nexus.service 已安装"

# 9. 只通过 nexus config 写入配置
echo "-> [9/11] 写入域名、带宽、ACME 与用户..."
# nexus config 以 root 运行，会新建 root 所有的 <db>.lock。nexus 用户打不开它，
# 服务启动就会 Permission denied，所以锁文件也要交给 nexus。
own_db() {
    for f in "$DB" "${DB}.lock"; do
        if [ -f "$f" ]; then
            chown nexus:nexus "$f"
            chmod 600 "$f"
        fi
    done
}
cfg() {
    "$NEXUS" --db "$DB" config "$@"
    own_db
}
cfg set domain "$DOMAIN"
cfg set bandwidth "$BW_UP" "$BW_DOWN"
if [ -n "$ACME_EMAIL" ]; then
    cfg set acme-email "$ACME_EMAIL"
fi
cfg set acme-directory "$ACME_DIRECTORY"
cfg gen reality
for u in $USERS; do
    cfg add user "$u"
done
cfg check >/dev/null || die "配置不完整"
echo "   [通过] 配置已写入 ${DB}"

# 10. 启动并等待 TLS-ALPN-01 证书
echo "-> [10/11] 启动 nexus 并等待证书..."
systemctl enable nexus >/dev/null 2>&1
systemctl restart nexus
sleep 2
require_running nexus
require_listen tcp 443

i=0
CERT_OK=0
while [ "$i" -lt 60 ]; do
    if cfg show | grep -qE '^  证书 certificate +[0-9]{4}-'; then
        CERT_OK=1
        break
    fi
    i=$((i + 1))
    sleep 5
done
if [ "$CERT_OK" -ne 1 ]; then
    echo "错误: 证书申请超时。请看 /var/log/nexus/nexus.log，确认 ${DOMAIN} 已解析到本机并且 443 从公网可达。"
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
echo "8. 混淆:                  不支持 Hysteria2 salamander。链接里不要加 obfs。"
echo ""
echo "常用命令: systemctl status nexus | systemctl restart nexus | journalctl -u nexus"
echo "升级:     nexus upgrade 会替换二进制，但在 Ubuntu 上不会自动重启，之后请执行 systemctl restart nexus"
echo ""
echo "========== 客户端配置（含密钥） =========="
cfg show --reveal
echo "要再添加用户: $NEXUS config add user <名字>（修改后重启 nexus 服务生效）"
echo ""
echo "注意: 请务必保持当前终端连接，另开一个新终端测试 ssh -p ${SSH_PORT} root@<IP> 登录成功后再退出！"
