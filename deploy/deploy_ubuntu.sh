#!/usr/bin/env bash
# Ubuntu / systemd 部署，是 deploy.sh（Alpine / OpenRC）的对应版本。
# 只安装本仓库的 nexus（VLESS Reality + Hysteria2 + ACME）。
# 只面向刚装好的 Ubuntu（22.04 / 24.04 及以后）：不做旧安装的迁移或修复。
#
# 用法: bash deploy_ubuntu.sh
# 没有命令行参数，脚本在终端里依次询问，每一项都带格式示例：
#   名字（主机名 vps-<名字>）、完整域名（须已解析到本机）、上行带宽、下行带宽、
#   用户名（至少一个，多个用空格分隔）、ACME 邮箱（可选，直接回车跳过）、
#   GitHub 只读 Token（私有仓库必填，公开仓库直接回车跳过，输入不回显）。
# nexus 至少需要一个用户才能启动；之后可用 nexus config add user <名字> 再添加。
# 带宽是整台机器的上限：上行是客户端到 nexus，下行是 nexus 到客户端。
# 整数单位是字节/秒；kbit / mbit / gbit（以及 kbps / mbps / gbps）是十进制比特/秒。
# 私有仓库：Token 用 Fine-grained token，只给这个仓库 Contents: Read-only。
#   单独下载本脚本： curl -fsSL -H "Authorization: Bearer <token>" -H "Accept: application/vnd.github.raw+json" \
#     -o deploy_ubuntu.sh "https://api.github.com/repos/wudixiaotie/nexus/contents/deploy/deploy_ubuntu.sh" && sudo bash deploy_ubuntu.sh
# 服务是 /etc/systemd/system/nexus.service；nexus upgrade 会用 systemctl restart nexus 重启它。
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
ask_secret() {
    # ask_secret <变量名> <提示>：同 ask，但输入不回显（Token）
    if [ -t 0 ]; then
        printf "%s: " "$2"
        read -rs reply || reply=""
        echo
    elif { : </dev/tty; } 2>/dev/null; then
        printf "%s: " "$2" >/dev/tty
        read -rs reply </dev/tty || reply=""
        echo >/dev/tty
    else
        die "需要在终端里运行，按提示逐项输入"
    fi
    printf -v "$1" '%s' "$reply"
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

# GitHub Token 可选：留空表示公开仓库。只允许 Token 用到的字符，不回显。
GH_TOKEN=$(printf '%s' "$GH_TOKEN" | tr -d ' \t\r')
if [ -n "$GH_TOKEN" ]; then
    printf '%s' "$GH_TOKEN" | grep -qE '^[A-Za-z0-9_.-]+$' || die "Token 格式不对 (例如 github_pat_...)"
fi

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

ARCH=$(uname -m)
case "$ARCH" in
    x86_64)  ARCH="amd64" ;;
    aarch64) ARCH="arm64" ;;
    *) die "不支持的 CPU 架构 $ARCH" ;;
esac

# 1. 安装基础依赖
echo "-> [1/9] 安装基础工具与 chrony..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl ca-certificates chrony iproute2 >/dev/null
# chrony：Reality 的时间戳和 ACME 都要求时钟正确。
systemctl enable --now chrony >/dev/null 2>&1 || systemctl restart chrony >/dev/null 2>&1 || true

echo "=========================================="
echo " 开始部署 Ubuntu nexus"
echo " 系统    : ${PRETTY_NAME:-Ubuntu}"
echo " 主机名  : ${HOSTNAME}"
echo " 域名    : ${DOMAIN}"
echo " 带宽    : 上行 ${BW_UP}  下行 ${BW_DOWN}"
echo "=========================================="
echo "-> 检测到系统架构: linux-$ARCH"

# 0. 设置登录欢迎界面
echo "-> [0/9] 设置新的登录欢迎界面..."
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
echo "-> [2/9] 设置主机名为 ${HOSTNAME}..."
hostnamectl set-hostname "${HOSTNAME}" 2>/dev/null || { echo "${HOSTNAME}" > /etc/hostname; hostname "${HOSTNAME}"; }
sed -i '/127.0.1.1/d' /etc/hosts
echo "127.0.1.1 ${HOSTNAME}" >> /etc/hosts
[ "$(hostname)" = "${HOSTNAME}" ] || die "主机名未生效: $(hostname)"
grep -qx "127.0.1.1 ${HOSTNAME}" /etc/hosts || die "/etc/hosts 中没有 ${HOSTNAME}"
echo "   [通过] 主机名为 ${HOSTNAME}"

# 3. 配置 512MB Swap
echo "-> [3/9] 配置 512MB Swap 防内存溢出..."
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

# 4. 内核参数
echo "-> [4/9] 配置内核参数 (swappiness=20, fq, BBR)..."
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

# 5. 常用命令别名
echo "-> [5/9] 配置常用命令别名..."
mkdir -p /etc/profile.d
cat > /etc/profile.d/aliases.sh << 'ALIASES'
alias ll='ls -al'
ALIASES
chmod 644 /etc/profile.d/aliases.sh

# 6. 下载官方静态二进制并安装 systemd 服务
echo "-> [6/9] 下载并校验 nexus ${ARCH}..."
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
        die "获取 Nexus 最新版本号失败，请检查网络连接。"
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
After=network-online.target chrony.service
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

# 7. 只通过 nexus config 写入配置
echo "-> [7/9] 写入域名、带宽、ACME 与用户..."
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

# 8. 启动并等待 TLS-ALPN-01 证书
echo "-> [8/9] 启动 nexus 并等待证书..."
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

# 9. 汇总
echo "-> [9/9] 完成"
echo ""
echo "=========================================="
echo " 部署全部完成！服务已启动"
echo "=========================================="
echo "1. 当前主机名:            $(hostname)"
echo "2. 域名:                  ${DOMAIN}"
echo "3. SSH:                   本脚本不改动 SSH 配置"
echo "4. 防火墙:                本脚本不改动防火墙，请确认已放行 443/tcp 与 443/udp"
echo "5. 内核:                  bbr / fq，swappiness=20（未禁用 IPv6）"
echo "6. Nexus:                 ${NEXUS_TAG}  用户 nexus  ${DB}"
echo "7. 带宽:                  上行 ${BW_UP}  下行 ${BW_DOWN}"
echo ""
echo "常用命令: systemctl status nexus | systemctl restart nexus | journalctl -u nexus"
echo "升级:     nexus upgrade（替换二进制后自动 systemctl restart nexus，失败自动回滚）"
echo ""
echo "========== 客户端配置（含密钥） =========="
cfg show --reveal
echo "要再添加用户: $NEXUS config add user <名字>（修改后重启 nexus 服务生效）"
echo ""
