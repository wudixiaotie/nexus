//! Hand-rolled argv parser. Flags may appear before the subcommand.

use std::net::SocketAddr;
use std::path::PathBuf;

use crate::{Error, Result};

pub const DEFAULT_DB: &str = "/var/lib/nexus/nexus.db";
pub const DEFAULT_LOG: &str = "/var/log/nexus/nexus.log";
pub const DEFAULT_ACME: &str = "https://acme-v02.api.letsencrypt.org/directory";

#[derive(Clone, Debug)]
pub enum Command {
    Run,
    Help(String),
    SetDomain(String),
    SetBandwidth(String, String),
    SetLimit(String, String),
    SetAcmeEmail(String),
    SetAcmeDirectory(String),
    DelLimit(String),
    DelAcmeEmail,
    DelAcmeDirectory,
    GenReality {
        force: bool,
    },
    AddUser {
        name: String,
        force: bool,
    },
    DelUser(String),
    Check,
    Show {
        reveal: bool,
    },
    Stats,
    /// `nexus stat <user>`: that user's traffic per day.
    UserStats(String),
    /// `nexus stat --decoy`: the decoy pages' hits and traffic per day.
    DecoyStats,
    SetTimezone(String),
    DelTimezone,
    SetHy2Devices(String),
    DelHy2Devices,
    SetObfs(String),
    DelObfs,
    SetIpv6(String),
    DelIpv6,
    SetVlessSessions(String),
    DelVlessSessions,
    Upgrade(crate::upgrade::Options),
    Version,
}

impl Command {
    /// Whether a successful command changed the database in a way the daemon
    /// only picks up at startup, so the "restart the service" hint applies.
    /// Every config change does, `timezone` included (log timestamps since
    /// 0.11.3). `check` and `show` change nothing.
    pub fn changes_daemon_config(&self) -> bool {
        !matches!(self, Command::Check | Command::Show { .. })
    }
}

#[derive(Clone, Debug)]
pub struct Opts {
    pub db: PathBuf,
    pub log: PathBuf,
    pub listen: SocketAddr,
    pub allow_loopback: bool,
    pub acme_directory: String,
    pub cmd: Command,
}

impl Opts {
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut db = PathBuf::from(DEFAULT_DB);
        let mut log = PathBuf::from(DEFAULT_LOG);
        let mut listen: SocketAddr = "0.0.0.0:443".parse().unwrap();
        let mut allow_loopback = false;
        let mut acme_directory = DEFAULT_ACME.to_string();
        let mut i = 1;
        let mut rest = Vec::new();
        while i < args.len() {
            let a = &args[i];
            if a == "--" {
                rest.extend(args[i + 1..].iter().cloned());
                break;
            }
            if let Some(v) = a.strip_prefix("--db=") {
                db = PathBuf::from(v);
            } else if a == "--db" {
                i += 1;
                db = PathBuf::from(need(&args, i, "--db")?);
            } else if let Some(v) = a.strip_prefix("--log=") {
                log = PathBuf::from(v);
            } else if a == "--log" {
                i += 1;
                log = PathBuf::from(need(&args, i, "--log")?);
            } else if let Some(v) = a.strip_prefix("--listen=") {
                listen = parse_listen(v)?;
            } else if a == "--listen" {
                i += 1;
                listen = parse_listen(need(&args, i, "--listen")?)?;
            } else if let Some(v) = a.strip_prefix("--acme-directory=") {
                acme_directory = v.to_string();
            } else if a == "--acme-directory" {
                i += 1;
                acme_directory = need(&args, i, "--acme-directory")?.to_string();
            } else if a == "--allow-loopback" {
                allow_loopback = true;
            } else if (a == "-h" || a == "--help" || a == "help") && rest.is_empty() {
                return Ok(Opts {
                    db,
                    log,
                    listen,
                    allow_loopback,
                    acme_directory,
                    cmd: Command::Help(help()),
                });
            } else if (a == "--version" || a == "-V") && rest.is_empty() {
                return Ok(Opts {
                    db,
                    log,
                    listen,
                    allow_loopback,
                    acme_directory,
                    cmd: Command::Version,
                });
            } else if a.starts_with('-')
                && (rest.is_empty() || (rest.len() == 1 && rest[0] == "run"))
            {
                return Err(err!("unknown flag {a}"));
            } else {
                rest.push(a.clone());
            }
            i += 1;
        }
        let cmd = parse_cmd(&rest)?;
        Ok(Opts {
            db,
            log,
            listen,
            allow_loopback,
            acme_directory,
            cmd,
        })
    }
}

fn need<'a>(args: &'a [String], i: usize, flag: &str) -> Result<&'a str> {
    args.get(i)
        .map(|s| s.as_str())
        .ok_or_else(|| err!("{flag} needs a value"))
}

fn parse_listen(s: &str) -> Result<SocketAddr> {
    s.parse().map_err(|_| err!("bad --listen {s}"))
}

fn parse_cmd(rest: &[String]) -> Result<Command> {
    if rest.is_empty() {
        return Ok(Command::Help(help()));
    }
    if rest[0] == "run" {
        if rest.len() == 1 {
            return Ok(Command::Run);
        }
        return Err(err!("run takes no arguments: {}", rest[1..].join(" ")));
    }
    if rest[0] == "help" {
        return Ok(Command::Help(help()));
    }
    if rest[0] == "stat" {
        if rest.len() == 1 {
            return Ok(Command::Stats);
        }
        if rest.len() == 2 && matches!(rest[1].as_str(), "-h" | "--help" | "help") {
            return Ok(Command::Help(stats_help()));
        }
        if rest[1..].iter().any(|a| a == "--decoy") {
            if rest.len() == 2 {
                return Ok(Command::DecoyStats);
            }
            return Err(err!(
                "stat --decoy 不能和用户名或其他参数一起用：{}（--decoy 看的是伪装页，不是某个用户；用户名可以叫 decoy，查它用 nexus stat decoy）",
                rest[1..].join(" ")
            ));
        }
        if rest.len() == 2 && !rest[1].starts_with('-') {
            return Ok(Command::UserStats(rest[1].clone()));
        }
        return Err(err!(
            "stat takes at most one user name: {}",
            rest[1..].join(" ")
        ));
    }
    if rest[0] == "version" && rest.len() == 1 {
        return Ok(Command::Version);
    }
    if rest[0] == "upgrade" {
        let mut o = crate::upgrade::Options::default();
        for a in &rest[1..] {
            match a.as_str() {
                "--check" => o.check = true,
                "--force" => o.force = true,
                "--no-restart" => o.no_restart = true,
                "-h" | "--help" | "help" => return Ok(Command::Help(upgrade_help())),
                other => {
                    return Err(err!(
                        "upgrade: unknown option {other}（见 nexus upgrade -h）"
                    ))
                }
            }
        }
        if o.check && (o.force || o.no_restart) {
            return Err(err!(
                "upgrade: --check 只查询，不能与 --force、--no-restart 同用"
            ));
        }
        return Ok(Command::Upgrade(o));
    }
    if rest[0] != "config" {
        return Err(err!("unknown command {}", rest[0]));
    }
    let sub = rest.get(1).map(String::as_str);
    if sub.is_none() || sub == Some("-h") || sub == Some("--help") || sub == Some("help") {
        return Ok(Command::Help(config_help()));
    }
    let force = rest.iter().any(|s| s == "--force");
    match sub {
        Some("set") if rest.get(2).map(String::as_str) == Some("domain") && rest.len() == 4 => {
            Ok(Command::SetDomain(rest[3].clone()))
        }
        Some("set") if rest.get(2).map(String::as_str) == Some("bandwidth") && rest.len() == 5 => {
            Ok(Command::SetBandwidth(rest[3].clone(), rest[4].clone()))
        }
        Some("set") if rest.get(2).map(String::as_str) == Some("limit") && rest.len() == 5 => {
            Ok(Command::SetLimit(rest[3].clone(), rest[4].clone()))
        }
        Some("set") if rest.get(2).map(String::as_str) == Some("acme-email") && rest.len() == 4 => {
            Ok(Command::SetAcmeEmail(rest[3].clone()))
        }
        Some("set")
            if rest.get(2).map(String::as_str) == Some("acme-directory") && rest.len() == 4 =>
        {
            Ok(Command::SetAcmeDirectory(rest[3].clone()))
        }
        Some("gen") if rest.get(2).map(String::as_str) == Some("reality") && rest.len() == 3 => {
            Ok(Command::GenReality { force: false })
        }
        Some("gen")
            if rest.get(2).map(String::as_str) == Some("reality") && rest.len() == 4 && force =>
        {
            Ok(Command::GenReality { force: true })
        }
        Some("add") if rest.get(2).map(String::as_str) == Some("user") && rest.len() == 4 => {
            Ok(Command::AddUser {
                name: rest[3].clone(),
                force: false,
            })
        }
        Some("add")
            if rest.get(2).map(String::as_str) == Some("user") && rest.len() == 5 && force =>
        {
            let name = rest[3..]
                .iter()
                .find(|s| s.as_str() != "--force")
                .cloned()
                .unwrap_or_default();
            Ok(Command::AddUser { name, force: true })
        }
        Some("del") if rest.get(2).map(String::as_str) == Some("user") && rest.len() == 4 => {
            Ok(Command::DelUser(rest[3].clone()))
        }
        Some("del") if rest.get(2).map(String::as_str) == Some("limit") && rest.len() == 4 => {
            Ok(Command::DelLimit(rest[3].clone()))
        }
        Some("set") if rest.get(2).map(String::as_str) == Some("timezone") && rest.len() == 4 => {
            Ok(Command::SetTimezone(rest[3].clone()))
        }
        Some("set")
            if matches!(
                rest.get(2).map(String::as_str),
                Some("vless-sessions" | "vless_sessions")
            ) && rest.len() == 4 =>
        {
            Ok(Command::SetVlessSessions(rest[3].clone()))
        }
        Some("del")
            if matches!(
                rest.get(2).map(String::as_str),
                Some("vless-sessions" | "vless_sessions")
            ) && rest.len() == 3 =>
        {
            Ok(Command::DelVlessSessions)
        }
        Some("set")
            if matches!(
                rest.get(2).map(String::as_str),
                Some("hy2-devices" | "hy2_devices")
            ) && rest.len() == 4 =>
        {
            Ok(Command::SetHy2Devices(rest[3].clone()))
        }
        Some("del")
            if matches!(
                rest.get(2).map(String::as_str),
                Some("hy2-devices" | "hy2_devices")
            ) && rest.len() == 3 =>
        {
            Ok(Command::DelHy2Devices)
        }
        Some("set") if rest.get(2).map(String::as_str) == Some("obfs") && rest.len() == 4 => {
            Ok(Command::SetObfs(rest[3].clone()))
        }
        Some("del") if rest.get(2).map(String::as_str) == Some("obfs") && rest.len() == 3 => {
            Ok(Command::DelObfs)
        }
        Some("set") if rest.get(2).map(String::as_str) == Some("ipv6") && rest.len() == 4 => {
            Ok(Command::SetIpv6(rest[3].clone()))
        }
        Some("del") if rest.get(2).map(String::as_str) == Some("ipv6") && rest.len() == 3 => {
            Ok(Command::DelIpv6)
        }
        Some("del") if rest.get(2).map(String::as_str) == Some("timezone") && rest.len() == 3 => {
            Ok(Command::DelTimezone)
        }
        Some("del") if rest.get(2).map(String::as_str) == Some("acme-email") && rest.len() == 3 => {
            Ok(Command::DelAcmeEmail)
        }
        Some("del")
            if rest.get(2).map(String::as_str) == Some("acme-directory") && rest.len() == 3 =>
        {
            Ok(Command::DelAcmeDirectory)
        }
        Some("check") if rest.len() == 2 => Ok(Command::Check),
        Some("show") if rest.len() == 2 => Ok(Command::Show { reveal: false }),
        Some("show") if rest.len() == 3 && rest[2] == "--reveal" => {
            Ok(Command::Show { reveal: true })
        }
        _ => Err(Error::new(config_help())),
    }
}

pub fn help() -> String {
    "\
nexus — VLESS Reality 与 Hysteria2 服务器

用法
  nexus                            显示本说明，退出码 0
  nexus [全局选项] run             前台运行服务器（OpenRC 与 systemd 服务都用这一条）
  nexus [全局选项] config ...      读写二进制数据库
  nexus [全局选项] stat            在线用户、连接数与 24 小时 / 30 天流量
  nexus [全局选项] stat USER       某个用户最近 30 天每天的流量
  nexus [全局选项] stat --decoy    伪装页最近 30 天每天的访问次数与流量
  nexus [全局选项] upgrade         升级到 GitHub 上的最新版本（需要 root）
  nexus version | --version        显示版本
  nexus -h | --help | help         本说明，退出码 0

全局选项
  --db PATH              数据库，默认 /var/lib/nexus/nexus.db
  --log PATH             日志，默认 /var/log/nexus/nexus.log（32 MiB 后轮转为 nexus.log.1）
  --listen ADDR          监听地址，默认 0.0.0.0:443（TCP 立即绑定，UDP 在证书就绪后绑定）
  --acme-directory URL   未写入数据库时使用的 ACME 目录，默认
                         https://acme-v02.api.letsencrypt.org/directory
  --allow-loopback       仅测试：允许连出 127.0.0.0/8 与 ::1。不写入数据库

退出码
  0  成功，包括 -h/--help
  1  命令失败（配置不完整、文件错误、运行时错误）
  2  用法错误

运行前必须已设置带宽，否则进程拒绝启动：
  nexus config set bandwidth <上行> <下行>
上行是客户端到 nexus 的总上限，下行是 nexus 到客户端的总上限。
整数单位是字节/秒；kbit mbit gbit（以及 kbps mbps gbps）是十进制比特/秒。

配置子命令见：nexus config -h
流量与在线查询见：nexus stat -h
升级见：nexus upgrade -h
"
    .to_string()
}

pub fn upgrade_help() -> String {
    "\
nexus upgrade — 升级到 GitHub 上的最新发行版

用法
  nexus [--db PATH] upgrade [--check] [--force] [--no-restart]

  --check       只检查有没有新版本，不下载、不改动，也不需要 root
  --force       已是最新（或更旧）时也重新安装发行版里的版本
  --no-restart  只替换程序，不重启服务

过程（需要 root）
  1. 从 github.com/wudixiaotie/nexus/releases/latest 的跳转读出最新版本号；
     不比当前版本新就显示“已是最新”并退出
  2. 下载与本机架构对应的 nexus-linux-amd64 或 nexus-linux-arm64，
     以及同一发行版里的 SHA256SUMS，校验 SHA-256
  3. 运行一次新程序确认它能启动且版本号正确
  4. 旧程序备份为 <程序路径>.bak（通常 /usr/local/bin/nexus.bak），
     新程序先写到同目录的临时文件，再用 rename 原子替换
  5. 守护进程在运行时重启服务：systemd 主机用 systemctl restart nexus，
     OpenRC 主机用 rc-service nexus restart（两者都没有 nexus 服务就提示手动
     重启）；守护进程没在运行则不去启动它
  6. 最多等 10 秒，看守护进程是否通过 <db>.sock 报告了新版本；
     没有就把 .bak 放回原处、再重启旧版本，并以退出码 1 结束

SHA256SUMS 与程序来自同一个发行版：它能发现下载损坏或被截断，
但防不了发行版本身被替换（保证完整性，不保证来源）；来源靠 HTTPS 连到 github.com。
升级不会改动数据库里的用户、证书和设置。

私有仓库：把只读 GitHub Token（Fine-grained，Contents: Read-only）放在环境变量
NEXUS_GITHUB_TOKEN，或保存到数据库同目录的 github.token（默认
/var/lib/nexus/github.token，chmod 600，只读第一行）。有 Token 时改从
api.github.com 读取发行版并下载资源，Token 只发给 GitHub，不会带到跳转后的
其它主机，也不会出现在输出里。没有 Token 时 404 会提示这一点。
"
    .to_string()
}

pub fn stats_help() -> String {
    "\
nexus stat — 谁在线、各有多少连接、各用了多少流量

用法
  nexus [--db PATH] stat
  nexus [--db PATH] stat USER
  nexus [--db PATH] stat --decoy

显示（三个表格）
  守护进程  每行一项，用横线分组：
            状态、在线用户（共几人）
            内存：实际（程序正在用的堆内存）/ 占用（进程 RSS，含分配器
            暂未归还的内存），括号里是上限和占用的占比
            VLESS 代理：当前 VLESS 代理数，括号里是全局上限、占比和本次启动后的峰值
            Hy2 代理：所有 Hy2 客户端正在代理的 TCP 流和 UDP 会话总数；
                      它没有全局上限，每个客户端最多 64 个 TCP 流、256 个 UDP 会话
            Hy2 客户端：已登录的 Hy2（QUIC）客户端连接数（设备数），同样带上限、占比、峰值
            上行速率、下行速率：最近 10 秒的实际速率（Mbps），括号里是设定带宽
            证书剩余天数，最近一次续期尝试的结果和时间（失败时多一行原因）
            至少有一个活动的代理连接才算在线
  连接      每个用户当前的 VLESS 代理数、Hy2 代理数（TCP 流和 UDP 会话）和
            Hy2 客户端数；来源 IP 后面的 ×N 是这个 IP 的代理数加 Hy2 客户端数
  流量      每个用户过去 24 小时、过去 30 天的上行、下行、合计。
            表尾（横线下面）有 伪装 VLESS / 伪装 Hy2 两行：被引到伪装页的访问，
            同样按过去 24 小时、过去 30 天统计，不计入任何用户；合计一列括号里
            是次数，如 46.0 KiB (14次)。伪装页的历史和用户流量一起存在 <db>.traffic，
            守护进程没运行时也能看。
            nexus stat --decoy 看它们最近 30 天的每日明细。
            上行 = 客户端 → 服务器，下行 = 服务器 → 客户端

守护进程没运行时不显示连接表格；守护进程表格只保留状态（未运行）和证书
两组。证书剩余天数和上次续期都存在数据库里，运行与否都能查到，重启不会丢；
只记最近一次尝试，每次覆盖，不累积；新装还没申请过证书时显示“从未续期”。
流量只显示已落盘的历史（<db>.traffic，每分钟落盘一次，
退出时再落盘一次，超过 30 天的桶自动丢弃）。
查询通过 <db>.sock 本地套接字（权限 0600，属于守护进程用户），请用 root 运行。
不显示密码、UUID 和链接。

stat USER
  某个用户最近 30 天每天的上行、下行、合计，新的一天在上，最后一行是 30 天合计，
  每天后面有按合计比例画的小条。没有流量的日子显示 0 B；今天和最早一天可能不满一天。
  按天切分用的时区默认取本机时区（/etc/localtime），读不到时用北京时间（UTC+08:00），
  可用 nexus config set timezone +05:30 之类修改（-14:00 到 +14:00）。
  已删除但还有历史的用户也能查，标题会标“（已删除）”；没有这个用户则报错。
  守护进程在运行时包含还没落盘的流量；没运行时只统计已落盘的（每分钟落盘一次）。

stat --decoy
  伪装页最近 30 天每天的访问次数和上行、下行，分 VLESS（TCP 443）和 Hy2（UDP 443）
  两组，新的一天在上，最后一行是 30 天合计。日期按上面同一个时区切分，数据来源
  和 stat USER 相同。--decoy 是选项，不会和叫 decoy 的用户冲突；不能和用户名同用。

访问日志（--log 指定的文件）每个代理连接两行。每行开头的时间戳在设置了
timezone 时用该时区（如 ...T21:13:16+08:00），没设置时用 UTC（...Z）；
修改 timezone 后重启服务才生效：
  conn open  proto=vless|hy2|hy2-udp user=名字 src=来源IP:端口 dst=目标域名或IP:端口 fam=4|6
  conn close ... dur=时长 up=上行字节 down=下行字节 by=结束原因
"
    .to_string()
}

pub fn config_help() -> String {
    "\
nexus config — 唯一允许的配置入口。状态在一个二进制库里，不要手改。

用法
  nexus config set domain DOMAIN
  nexus config set bandwidth UP DOWN
  nexus config set acme-email EMAIL
  nexus config set acme-directory HTTPS-URL
  nexus config set limit KEY VALUE
  nexus config set timezone OFFSET
  nexus config set hy2-devices N
  nexus config set vless-sessions N
  nexus config set obfs on|off
  nexus config set ipv6 on|off
  nexus config add user NAME [--force]
  nexus config gen reality [--force]
  nexus config del user NAME
  nexus config del limit KEY
  nexus config del acme-email
  nexus config del acme-directory
  nexus config del timezone
  nexus config del hy2-devices
  nexus config del vless-sessions
  nexus config del obfs
  nexus config del ipv6
  nexus config check
  nexus config show [--reveal]
  nexus config -h

set / add / del
  domain            主机名，Reality SNI 与证书名
  bandwidth         必填。UP DOWN，见 nexus -h
  acme-email        写入 ACME 账户 contact（mailto:）
  acme-directory    覆盖 --acme-directory，必须是 https URL
  timezone OFFSET   stat USER 按天切分用的时区偏移，如 +08:00、-05:00、+05:30、utc；
                    默认取本机时区（/etc/localtime），读不到时用 +08:00（北京时间）。
                    del timezone 恢复默认。
                    访问日志的时间戳也用这个时区（带偏移，如 +08:00）；没设置时
                    日志用 UTC（Z），不取本机时区。修改后重启服务才对日志生效
  hy2-devices N     每个用户同时在线的 Hy2 客户端（QUIC 连接）上限，1 到 255，默认 5。
                    满额后新连接到来时，只顶掉已经静默超过 20 秒（两个 10 秒心跳都没到）
                    的旧连接；心跳正常的连接不会被顶掉，新连接被拒绝（连接关闭，
                    应用错误码 0x107，访问日志 err=device limit）。重启服务生效。
                    del hy2-devices 恢复默认
  vless-sessions N  每个用户同时在线的 VLESS 会话上限，1 到 65535，默认 512。
                    超出时新会话被拒绝（不会顶掉旧会话，访问日志
                    err=session limit N）。stat 里 VLESS 代理的总上限取
                    用户数乘 N 与内存推导值中较小的一个。重启服务生效。
                    del vless-sessions 恢复默认
  obfs on|off       Hy2 salamander 混淆，默认 off。on 时生成一个新的随机密码（再次 on
                    会换新密码；off 删除密码），nexus config show --reveal 查看，填进
                    客户端 obfs 的 password。开启后 UDP 443 只接受混淆包，普通 QUIC
                    与 HTTP/3 伪装页都打不开，所有 Hy2 客户端必须同步配置。
                    重启服务生效。del obfs 等同 off
  ipv6 on|off       出站 IPv6 开关，默认 off。off 时 VLESS、Hy2 TCP、Hy2 UDP 都不连
                    全局 IPv6 地址，只有 IPv6 的目标会失败（ipv6 disabled）。on 时按
                    本机是否有 IPv6 路由自动判断（v0.6.2 的行为）。重启服务生效。
                    del ipv6 恢复默认（off）
                    注意：开启 IPv6 出站有很大风险被谷歌判定为中国（送中），除非确认 IPv6 网段干净，否则建议保持关闭。
  limit KEY VALUE   覆盖启动时推导的内存参数。KEY：
                      fraction     可用内存百分比，30 或 0.30
                      ceiling      硬顶，默认 200mib
                      rtt          假定往返，默认 250ms
                      headroom     带宽时延积倍数，默认 2
                      vless-pool   VLESS 一侧上限（字节，可带 kib/mib）
                      quic-pool    QUIC 一侧上限
                      sessions     VLESS 会话上限（Hy2 客户端上限固定为用户数乘 hy2-devices）
                      quic-window  连接接收窗口
                      stream-window 流接收窗口
                      per-conn     单连接一次读取的字节数
                    未设置的项由启动时的内存与带宽推导：
                    预算 = min(可用内存的 30%, 200 MiB) − 基线；
                    缓冲池 = min(带宽 × 250ms × 2, 预算)，每侧至少留 15%。
  add user NAME     新建用户（已存在则失败）。打印 UUID 与 Hy2 密码；
                    --force 则更换已有用户的 UUID 与密码
  gen reality       生成 Reality 私钥与 short_id。已存在则只打印公钥；
                    --force 重新生成
  del user NAME     删除用户
  del limit KEY     去掉一项覆盖，恢复推导值
  del acme-email / del acme-directory
                    清除对应字段

show
  打印域名、证书有效期、带宽与推导的内存方案、用户名。
  Reality 公钥、short_id、用户 UUID 与密码默认隐藏（显示“已隐藏（--reveal 显示）”或 ***），
  --reveal 才显示这些。客户端链接（vless://、hy2://）从不打印。
  Reality 私钥不显示。

check
  域名、Reality、至少一个用户、带宽都齐才打印 ok。

退出码与全局选项同 nexus -h。守护进程只回写 ACME 账户和证书。

示例
  nexus config set domain proxy.example.com
  nexus config set bandwidth 100mbit 100mbit
  nexus config set acme-email admin@example.com
  nexus config gen reality
  nexus config add user alice
  nexus config show --reveal
"
    .to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_config_change_asks_for_a_restart_including_timezone() {
        let cmd = |s: &str| {
            Opts::parse(
                &std::iter::once("nexus")
                    .chain(s.split_whitespace())
                    .map(String::from)
                    .collect::<Vec<_>>(),
            )
            .unwrap()
            .cmd
        };
        for s in [
            "config set domain proxy.example.com",
            "config set bandwidth 100mbit 100mbit",
            "config set acme-email admin@example.com",
            "config set timezone +08:00",
            "config del timezone",
            "config set hy2-devices 3",
            "config del hy2-devices",
            "config set vless-sessions 10",
            "config del vless-sessions",
            "config set ipv6 on",
            "config del ipv6",
            "config set obfs secret",
            "config del obfs",
            "config gen reality",
            "config add user alice",
            "config del user alice",
        ] {
            assert!(cmd(s).changes_daemon_config(), "{s}");
        }
        for s in ["config check", "config show"] {
            assert!(!cmd(s).changes_daemon_config(), "{s}");
        }
    }

    #[test]
    fn upgrade_and_version_commands_parse() {
        let args = |s: &str| -> Vec<String> {
            std::iter::once("nexus")
                .chain(s.split_whitespace())
                .map(String::from)
                .collect()
        };
        use crate::upgrade::Options;
        let o = Opts::parse(&args("upgrade")).unwrap();
        assert!(matches!(o.cmd, Command::Upgrade(x) if x == Options::default()));
        let o = Opts::parse(&args("upgrade --force --no-restart")).unwrap();
        assert!(
            matches!(o.cmd, Command::Upgrade(x) if x == Options { check: false, force: true, no_restart: true })
        );
        let o = Opts::parse(&args("--db /tmp/x.db upgrade --check")).unwrap();
        assert!(matches!(o.cmd, Command::Upgrade(x) if x.check));
        assert_eq!(o.db, PathBuf::from("/tmp/x.db"));
        assert!(Opts::parse(&args("upgrade --check --force")).is_err());
        assert!(Opts::parse(&args("upgrade --bogus")).is_err());
        assert!(matches!(
            Opts::parse(&args("upgrade -h")).unwrap().cmd,
            Command::Help(t) if t.contains("SHA256SUMS")
        ));
        for v in ["version", "--version", "-V"] {
            assert!(
                matches!(Opts::parse(&args(v)).unwrap().cmd, Command::Version),
                "{v}"
            );
        }
        assert!(help().contains("nexus upgrade"));
    }

    use super::*;

    fn args(s: &str) -> Vec<String> {
        std::iter::once("nexus")
            .chain(s.split_whitespace())
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn vless_sessions_commands_parse() {
        for key in ["vless-sessions", "vless_sessions"] {
            let o = Opts::parse(&args(&format!("config set {key} 100"))).unwrap();
            assert!(matches!(o.cmd, Command::SetVlessSessions(n) if n == "100"));
            let o = Opts::parse(&args(&format!("config del {key}"))).unwrap();
            assert!(matches!(o.cmd, Command::DelVlessSessions));
        }
        assert!(Opts::parse(&args("config set vless-sessions")).is_err());
        let o = Opts::parse(&args("config -h")).unwrap();
        assert!(matches!(o.cmd, Command::Help(t) if t.contains("vless-sessions")));
    }

    #[test]
    fn hy2_devices_commands_parse() {
        for key in ["hy2-devices", "hy2_devices"] {
            let o = Opts::parse(&args(&format!("config set {key} 3"))).unwrap();
            assert!(matches!(o.cmd, Command::SetHy2Devices(n) if n == "3"));
            let o = Opts::parse(&args(&format!("config del {key}"))).unwrap();
            assert!(matches!(o.cmd, Command::DelHy2Devices));
        }
        assert!(Opts::parse(&args("config set hy2-devices")).is_err());
        assert!(Opts::parse(&args("config del hy2-devices 3")).is_err());
        let o = Opts::parse(&args("config -h")).unwrap();
        assert!(matches!(o.cmd, Command::Help(t) if t.contains("hy2-devices")));
    }

    #[test]
    fn obfs_commands_parse() {
        let o = Opts::parse(&args("config set obfs on")).unwrap();
        assert!(matches!(o.cmd, Command::SetObfs(v) if v == "on"));
        let o = Opts::parse(&args("config set obfs off")).unwrap();
        assert!(matches!(o.cmd, Command::SetObfs(v) if v == "off"));
        let o = Opts::parse(&args("config del obfs")).unwrap();
        assert!(matches!(o.cmd, Command::DelObfs));
        assert!(Opts::parse(&args("config set obfs")).is_err());
        assert!(Opts::parse(&args("config del obfs now")).is_err());
        let o = Opts::parse(&args("config -h")).unwrap();
        assert!(matches!(o.cmd, Command::Help(t) if t.contains("salamander")));
    }

    #[test]
    fn ipv6_commands_parse() {
        let o = Opts::parse(&args("config set ipv6 on")).unwrap();
        assert!(matches!(o.cmd, Command::SetIpv6(v) if v == "on"));
        let o = Opts::parse(&args("config set ipv6 off")).unwrap();
        assert!(matches!(o.cmd, Command::SetIpv6(v) if v == "off"));
        let o = Opts::parse(&args("config del ipv6")).unwrap();
        assert!(matches!(o.cmd, Command::DelIpv6));
        assert!(Opts::parse(&args("config set ipv6")).is_err());
        assert!(Opts::parse(&args("config del ipv6 now")).is_err());
        let o = Opts::parse(&args("config -h")).unwrap();
        assert!(matches!(o.cmd, Command::Help(t) if t.contains("ipv6 on|off")));
        let o = Opts::parse(&args("config -h")).unwrap();
        assert!(matches!(o.cmd, Command::Help(t) if t.contains("送中")));
    }

    #[test]
    fn parses_run_and_config() {
        let o = Opts::parse(&args("--db /tmp/n.db --log /tmp/n.log")).unwrap();
        assert!(matches!(o.cmd, Command::Help(_)));
        let o = Opts::parse(&args("run --db /tmp/n.db")).unwrap();
        assert!(matches!(o.cmd, Command::Run));
        assert_eq!(o.db, PathBuf::from("/tmp/n.db"));
        let o = Opts::parse(&args("config add user ada")).unwrap();
        assert!(matches!(o.cmd, Command::AddUser { name, force } if name == "ada" && !force));
        let o = Opts::parse(&args("config add user ada --force")).unwrap();
        assert!(matches!(o.cmd, Command::AddUser { name, force } if name == "ada" && force));
        let o = Opts::parse(&args("config del user ada")).unwrap();
        assert!(matches!(o.cmd, Command::DelUser(n) if n == "ada"));
        // The old aliases are gone (one spelling per action).
        assert!(Opts::parse(&args("config gen user ada")).is_err());
        assert!(Opts::parse(&args("config rm user ada")).is_err());
        let o = Opts::parse(&args("config gen reality --force")).unwrap();
        assert!(matches!(o.cmd, Command::GenReality { force: true }));
        let o = Opts::parse(&args("config show --reveal")).unwrap();
        assert!(matches!(o.cmd, Command::Show { reveal: true }));
        let o = Opts::parse(&args("config del limit rtt")).unwrap();
        assert!(matches!(o.cmd, Command::DelLimit(k) if k == "rtt"));
        for old in ["stats", "status"] {
            let e = Opts::parse(&args(old)).unwrap_err().to_string();
            assert!(e.contains("unknown command"), "{e}");
        }
        let o = Opts::parse(&args("stat")).unwrap();
        assert!(matches!(o.cmd, Command::Stats));
        assert!(
            matches!(Opts::parse(&args("stat extra")).unwrap().cmd, Command::UserStats(u) if u == "extra")
        );
        assert!(Opts::parse(&args("stat a b")).is_err());
        // `--decoy` is an option, so a user may still be called `decoy`.
        assert!(matches!(
            Opts::parse(&args("stat --decoy")).unwrap().cmd,
            Command::DecoyStats
        ));
        assert!(
            matches!(Opts::parse(&args("stat decoy")).unwrap().cmd, Command::UserStats(u) if u == "decoy")
        );
        for bad in [
            "stat --decoy alice",
            "stat alice --decoy",
            "stat --decoy --decoy",
        ] {
            let e = Opts::parse(&args(bad)).unwrap_err().to_string();
            assert!(
                e.contains("--decoy") && e.contains("不能和用户名"),
                "{bad}: {e}"
            );
        }
        let o = Opts::parse(&args("stat -h")).unwrap();
        assert!(matches!(o.cmd, Command::Help(t) if t.contains("stat --decoy")));
        let o = Opts::parse(&args("stat -h")).unwrap();
        assert!(matches!(o.cmd, Command::Help(t) if t.contains("conn open")));
        let o = Opts::parse(&args("config -h")).unwrap();
        assert!(matches!(o.cmd, Command::Help(t) if t.contains("acme-email")));
        let o = Opts::parse(&args("-h")).unwrap();
        assert!(matches!(o.cmd, Command::Help(t) if t.contains("退出码")));
        let o = Opts::parse(&args("config set bandwidth 100mbit 50mbit")).unwrap();
        assert!(matches!(o.cmd, Command::SetBandwidth(u, d) if u == "100mbit" && d == "50mbit"));
        let o = Opts::parse(&args("config set limit ceiling 200mib")).unwrap();
        assert!(matches!(o.cmd, Command::SetLimit(k, v) if k == "ceiling" && v == "200mib"));
        let o = Opts::parse(&args("--allow-loopback --listen 127.0.0.1:8443")).unwrap();
        assert!(o.allow_loopback);
        assert_eq!(o.listen.port(), 8443);
    }
}
