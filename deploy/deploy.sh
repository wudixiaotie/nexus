#!/bin/sh
# Alpine / OpenRC 部署。只安装本仓库的 nexus（VLESS Reality + Hysteria2 + ACME）。
# 只面向刚用 reinstall.sh 重装好的 Alpine：不做旧安装的迁移或修复。
# 可以单独下载运行，此时 nexus.openrc 从最新 release 的 tag 下载。
#
# 用法: sh deploy.sh
# 没有命令行参数，脚本在终端里依次询问，每一项都带格式示例：
#   名字（主机名 vps-<名字>）、完整域名（须已解析到本机）、上行带宽、下行带宽、
#   用户名（至少一个，多个用空格分隔）、ACME 邮箱（可选，直接回车跳过）、
#   GitHub 只读 Token（私有仓库必填，公开仓库直接回车跳过，输入不回显）。
# nexus 至少需要一个用户才能启动；之后可用 nexus config add user <名字> 再添加。
# 带宽是整台机器的上限：上行是客户端到 nexus，下行是 nexus 到客户端。
# 整数单位是字节/秒；kbit / mbit / gbit（以及 kbps / mbps / gbps）是十进制比特/秒。
# SSH 端口由 reinstall.sh 配好，本脚本自动检测。
# 私有仓库：Token 用 Fine-grained token，只给这个仓库 Contents: Read-only。
#   单独下载本脚本： curl -fsSL -H "Authorization: Bearer <token>" -H "Accept: application/vnd.github.raw+json" \
#     -o deploy.sh "https://api.github.com/repos/wudixiaotie/nexus/contents/deploy/deploy.sh" && sh deploy.sh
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

[ "$#" -eq 0 ] || die "本脚本不接受参数，直接运行 sh $0，按提示逐项输入"

# 逐项在终端里询问；没有终端（例如管道运行）时从 /dev/tty 读。
ask() {
    # ask <变量名> <提示>
    if [ -t 0 ]; then
        printf "%s: " "$2"
        read -r reply || reply=""
    elif [ -r /dev/tty ]; then
        printf "%s: " "$2" >/dev/tty
        read -r reply </dev/tty || reply=""
    else
        die "需要在终端里运行，按提示逐项输入"
    fi
    eval "$1=\$reply"
}
need() {
    [ -n "$1" ] || die "$2不能为空"
}
ask_secret() {
    # ask_secret <变量名> <提示>：同 ask，但输入不回显（Token）
    if [ -t 0 ]; then
        printf "%s: " "$2"
        stty -echo 2>/dev/null || true
        read -r reply || reply=""
        stty echo 2>/dev/null || true
        echo
    elif [ -r /dev/tty ]; then
        printf "%s: " "$2" >/dev/tty
        stty -echo </dev/tty 2>/dev/null || true
        read -r reply </dev/tty || reply=""
        stty echo </dev/tty 2>/dev/null || true
        echo >/dev/tty
    else
        die "需要在终端里运行，按提示逐项输入"
    fi
    eval "$1=\$reply"
}
ask VPS_NAME "1/7 名字，将作为主机名 vps-<名字> (例如 node1)"
need "$VPS_NAME" "名字"
ask DOMAIN "2/7 完整域名，须已解析到本机 (例如 proxy.example.com)"
need "$DOMAIN" "域名"
ask BW_UP "3/7 上行带宽，客户端到 nexus (例如 100mbit)"
need "$BW_UP" "上行带宽"
ask BW_DOWN "4/7 下行带宽，nexus 到客户端 (例如 100mbit)"
need "$BW_DOWN" "下行带宽"
ask USERS "5/7 用户名，多个用空格分隔 (例如 alice bob)"
ask ACME_EMAIL "6/7 ACME 邮箱，可选，直接回车跳过 (例如 admin@example.com)"
ask_secret GH_TOKEN "7/7 GitHub 只读 Token，私有仓库必填，公开仓库直接回车跳过，输入不显示 (例如 github_pat_...)"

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

# GitHub Token 可选：留空表示公开仓库。只允许 Token 用到的字符，不回显。
GH_TOKEN=$(printf '%s' "$GH_TOKEN" | tr -d ' \t\r')
if [ -n "$GH_TOKEN" ]; then
    printf '%s' "$GH_TOKEN" | grep -qE '^[A-Za-z0-9_.-]+$' || die "Token 格式不对 (例如 github_pat_...)"
fi

SSH_PORT=$(grep -E '^Port[[:space:]]+[0-9]+' /etc/ssh/sshd_config.d/01-port.conf 2>/dev/null | awk '{print $2}')
if [ -z "$SSH_PORT" ]; then
    SSH_PORT=$(sshd -T 2>/dev/null | awk 'tolower($1) == "port" {print $2}')
fi
if [ -z "$SSH_PORT" ] || ! echo "$SSH_PORT" | grep -qE '^[0-9]+$'; then
    echo "错误: 无法检测到有效的 SSH 端口！请确认已使用 reinstall.sh --ssh-port 完成系统安装。"
    exit 1
fi
echo "检测到 SSH 端口: ${SSH_PORT}"

HOSTNAME="vps-${VPS_NAME}"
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
# 默认路由所在网卡的 IPv4（网卡不一定叫 eth0）。
IF=$(ip -4 route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
IP=$(ip -4 addr show dev "$IF" 2>/dev/null | awk '/inet / {print $2; exit}' | cut -d/ -f1)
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
# 只放行 SSH/tcp、443/tcp、443/udp（IPv4）。
# IPv6 在第 6 步关闭；nexus 出站 IPv6 默认本来就是关的；
# 只要域名没有 AAAA 记录，ACME TLS-ALPN-01 走 IPv4 即可。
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
echo "   [通过] nftables 已加载，放行 ${SSH_PORT}/tcp 与 443/tcp、443/udp"

# 4. 补充 SSH 安全配置
echo "-> [4/11] 补充 SSH 安全配置..."
mkdir -p /etc/ssh/sshd_config.d
# sshd 取先读到的值，Include 在主配置开头，所以文件名用 00- 排在 reinstall 的 01-*.conf 前面。
cat > /etc/ssh/sshd_config.d/00-nexus-hardening.conf << EOF
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
EOF

grep -q "^Include /etc/ssh/sshd_config.d/\*.conf" /etc/ssh/sshd_config || echo "Include /etc/ssh/sshd_config.d/*.conf" >> /etc/ssh/sshd_config

if sshd -t; then
    if ! rc-service sshd restart >/dev/null 2>&1; then
        die "sshd 重启失败，请不要关闭当前会话"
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

# 关闭 IPv6：nexus 出站 IPv6 默认本来就是关的；只要域名没有 AAAA 记录，
# ACME TLS-ALPN-01 走 IPv4 即可。整个文件重写，重复运行结果相同。
# /etc/sysctl.conf 在开机时比 /etc/sysctl.d 后应用，上面已删掉其中的 disable_ipv6 行。
mkdir -p /etc/sysctl.d
cat > /etc/sysctl.d/99-nexus-ipv6.conf << 'IPV6OFF'
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
net.ipv6.conf.lo.disable_ipv6 = 1
IPV6OFF
sysctl -p /etc/sysctl.d/99-nexus-ipv6.conf >/dev/null 2>&1 || true
if [ ! -e /proc/sys/net/ipv6/conf/all/disable_ipv6 ]; then
    echo "   [通过] 内核没有 IPv6"
elif [ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6)" = "1" ]; then
    echo "   [通过] IPv6 已关闭"
else
    die "IPv6 未关闭（/proc/sys/net/ipv6/conf/all/disable_ipv6 不是 1）"
fi
# /etc/resolv.conf 里如果只有 IPv6 的 nameserver，关闭 IPv6 后 nexus 无法解析域名：
# 它按顺序尝试各个 nameserver，IPv6 的会立刻失败，但不会改用 1.1.1.1。只提示，不改文件。
if [ -f /etc/resolv.conf ] && grep -qE '^nameserver[[:space:]]' /etc/resolv.conf \
    && ! grep -qE '^nameserver[[:space:]]+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' /etc/resolv.conf; then
    echo "   [注意] /etc/resolv.conf 没有 IPv4 的 nameserver，只有 IPv6 的；关闭 IPv6 后域名解析会失败，请加入一个 IPv4 的 nameserver（例如 1.1.1.1）"
fi

# 7. 常用命令别名
echo "-> [7/11] 配置常用命令别名..."
mkdir -p /etc/profile.d
cat << 'ALIASES' > /etc/profile.d/aliases.sh
alias ll='ls -al'
ALIASES
chmod 644 /etc/profile.d/aliases.sh

# 8. 下载官方静态二进制并安装 OpenRC
echo "-> [8/11] 下载并校验 nexus ${ARCH}..."
# 私有仓库：用 GitHub 只读 Token 访问 api.github.com。Token 经 stdin 交给 curl
# （-K -），不出现在进程参数里；curl 跳转到别的主机（资源存储）时自动去掉
# Authorization，所以 Token 不会发给 GitHub 以外的地方。
GH_API="https://api.github.com/repos/wudixiaotie/nexus"
gh_curl() {
    # gh_curl <Accept> <curl 其余参数...>
    gh_accept="$1"
    shift
    printf 'header = "Authorization: Bearer %s"\n' "$GH_TOKEN" \
        | curl -fsSL -K - -A nexus -H "Accept: ${gh_accept}" -H "X-GitHub-Api-Version: 2022-11-28" "$@"
}
gh_release_tag() {
    # gh_release_tag <release JSON>
    printf '%s' "$1" | tr -d ' \t\r\n' \
        | sed -n 's|.*"tag_name":"\(v[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)".*|\1|p' | head -n 1
}
gh_asset_url() {
    # gh_asset_url <release JSON> <资源名>：资源的 API 地址（url 与 name 在同一个对象里）
    printf '%s' "$1" | tr -d ' \t\r\n' \
        | sed -n 's|.*"url":"\(https://api.github.com/repos/wudixiaotie/nexus/releases/assets/[0-9]*\)"[^{}]*"name":"'"$2"'".*|\1|p' | head -n 1
}
ASSET="nexus-linux-${ARCH}"
if [ -n "$GH_TOKEN" ]; then
    echo "   使用 GitHub Token 访问私有仓库..."
    RELEASE_JSON=$(gh_curl "application/vnd.github+json" "${GH_API}/releases/latest") \
        || die "读取最新 release 失败：请检查 Token 是否有效，并有 Contents: Read-only 权限"
    NEXUS_TAG=$(gh_release_tag "$RELEASE_JSON")
    [ -n "$NEXUS_TAG" ] || die "获取 Nexus 最新版本号失败"
    ASSET_URL=$(gh_asset_url "$RELEASE_JSON" "$ASSET")
    SUMS_URL=$(gh_asset_url "$RELEASE_JSON" "SHA256SUMS")
    [ -n "$ASSET_URL" ] || die "release ${NEXUS_TAG} 里没有 ${ASSET}"
    [ -n "$SUMS_URL" ] || die "release ${NEXUS_TAG} 里没有 SHA256SUMS"
    echo "   获取到 Nexus 最新版本: ${NEXUS_TAG}，正在下载 ${ASSET}..."
    gh_curl "application/octet-stream" --retry 3 -o "/tmp/${ASSET}" "$ASSET_URL"
    gh_curl "application/octet-stream" --retry 3 -o /tmp/SHA256SUMS "$SUMS_URL"
else
    NEXUS_TAG=$(curl -fsSL -o /dev/null -w '%{url_effective}' https://github.com/wudixiaotie/nexus/releases/latest | sed -E 's|.*/tag/||')
    if [ -z "$NEXUS_TAG" ] || [ "$NEXUS_TAG" = "https://github.com/wudixiaotie/nexus/releases/latest" ]; then
        echo "错误: 获取 Nexus 最新版本号失败，请检查网络连接。"
        exit 1
    fi
    echo "   获取到 Nexus 最新版本: ${NEXUS_TAG}，正在下载 ${ASSET}..."
    curl -fL --retry 3 -o "/tmp/${ASSET}" "https://github.com/wudixiaotie/nexus/releases/download/${NEXUS_TAG}/${ASSET}"
    curl -fL --retry 3 -o /tmp/SHA256SUMS "https://github.com/wudixiaotie/nexus/releases/download/${NEXUS_TAG}/SHA256SUMS"
fi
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
if [ -n "$GH_TOKEN" ]; then
    # 给 nexus upgrade 用：root 所有、权限 600，nexus 服务用户读不到。
    ( umask 077; printf '%s\n' "$GH_TOKEN" > /var/lib/nexus/github.token )
    chown root:root /var/lib/nexus/github.token
    chmod 600 /var/lib/nexus/github.token
    echo "   [通过] Token 已保存到 /var/lib/nexus/github.token（root，600），nexus upgrade 会读它"
fi
# busybox adduser -S 不会建同名组（默认进 nogroup），先建组再把用户放进去。
addgroup -S nexus
adduser -S -D -H -s /sbin/nologin -h /var/lib/nexus -G nexus nexus
chmod 700 /var/lib/nexus
chown nexus:nexus /var/lib/nexus
# 日志放在自己的目录里，目录归 nexus，轮转时的 rename/新建才有权限。
mkdir -p /var/log/nexus
chown nexus:nexus /var/log/nexus
chmod 750 /var/log/nexus

SCRIPT_DIR=$(cd -- "$(dirname "$0")" && pwd)
if [ -f "${SCRIPT_DIR}/nexus.openrc" ]; then
    cp "${SCRIPT_DIR}/nexus.openrc" /etc/init.d/nexus
elif [ -n "$GH_TOKEN" ]; then
    gh_curl "application/vnd.github.raw+json" -o /etc/init.d/nexus "${GH_API}/contents/deploy/nexus.openrc?ref=${NEXUS_TAG}"
else
    curl -fsSL -o /etc/init.d/nexus "https://raw.githubusercontent.com/wudixiaotie/nexus/${NEXUS_TAG}/deploy/nexus.openrc"
fi
chmod 755 /etc/init.d/nexus
grep -q '/usr/local/bin/nexus' /etc/init.d/nexus || die "OpenRC 服务文件不对"
# capabilities= 由 supervise-daemon 实现（Alpine 3.20 起的 OpenRC 都支持）。
# 旧版没有这个选项，改给二进制 setcap。
SD_SH=""
for f in /lib/rc/sh/supervise-daemon.sh /usr/libexec/rc/sh/supervise-daemon.sh; do
    [ -f "$f" ] && SD_SH="$f" && break
done
if [ -n "$SD_SH" ] && grep -q -- '--capabilities' "$SD_SH"; then
    echo "   [通过] OpenRC 支持 capabilities，SO_RCVBUFFORCE 由服务环境授予"
else
    echo "   OpenRC 未声明 capabilities，改用 setcap"
    apk add -q libcap
    setcap cap_net_admin,cap_net_bind_service+ep "$NEXUS" || die "setcap 失败"
    echo "   [通过] setcap cap_net_admin,cap_net_bind_service"
fi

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
echo "5. 内核:                  bbr / fq，swappiness=20（已禁用 IPv6）"
echo "6. Nexus:                 ${NEXUS_TAG}  用户 nexus  ${DB}"
echo "7. 带宽:                  上行 ${BW_UP}  下行 ${BW_DOWN}"
echo ""
echo "========== 客户端配置（含密钥） =========="
cfg show --reveal
echo "要再添加用户: $NEXUS config add user <名字>（修改后重启 nexus 服务生效）"
echo ""
echo "注意: 请务必保持当前终端连接，另开一个新终端测试 ssh -p ${SSH_PORT} root@<IP> 登录成功后再退出！"
