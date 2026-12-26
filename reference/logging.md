# 日志约定（Rust 版）

本文是 Rust 版 `campusnet` 日志口径的单一来源。修改日志级别、事件名或字段时同步更新本文与测试。

## 1. 两条通道

| 通道 | 写入方 | 位置与格式 |
| --- | --- | --- |
| 系统日志 | 除 `edge-dns` 外的常驻服务、钩子与命令 | `logger -t <tag> -p user.<level> -- "event=<event> level=<level> ts=<epoch> <正文>"`，进入 OpenWrt `logd` 8 MB 环形缓冲 |
| edge-dns 文件日志 | `campusnet edge-dns` | `$EDNS_LOG`（默认 `/tmp/edge-dns.log`），每行 `YYYY-MM-DD HH:MM:SS <level> event=<event> ts=<epoch> <正文>` |

- 所有日志一条事件一行，`GATE CLOSED` 的说明已合并进同一行。
- `ts=<epoch>` 为 Unix 秒，便于与状态文件、黑匣子对齐。
- **Rust 版 `edge-dns` 不写 syslog**：`logread | grep edge-dns` 不会有输出，排障请看 `tail /tmp/edge-dns.log`（这是相对 sh 版的通道变化）。
- `EDNS_DRY=1` 时文件日志写到 `$EDNS_RUN/dry/log`，不会写线上 syslog（本来也不写）。
- 普通命令的 stdout 仅用于交互输出（如 `--help`、`--dry-run` 计划、状态查询），不作为日志采集来源；procd 服务的 `stdout` 已设为 0，避免与 syslog 重复。

## 2. 级别

`log_msg` 与 `edge-dns` 文件日志使用同一组级别：

| 级别 | 用途 |
| --- | --- |
| `debug` | 高频采样（`diag-log`）与批量过程；默认不在告警规则里出现 |
| `info` | 正常状态变化、启动、登录尝试 |
| `notice` | 成功、恢复、切换（`authenticated OK`、`GATE OPEN`、`edge.pinned`） |
| `warn` | 可恢复异常、配置非法、限频提示、`ALL-FAIL` |
| `err` | 凭据缺失、配置缺失、阻断规则建立失败等致命错误 |

`logger -p user.<level>` 对应 `logread -l` 可按 `user.err`、`user.warn` 等过滤。

## 3. tag 与主要事件

| tag | 来源 | 主要事件前缀 |
| --- | --- | --- |
| `campus-drcom` | `src/drcom.rs` | `drcom.started`、`drcom.login_attempt`、`drcom.auth_ok`、`drcom.auth_blocked`、`drcom.portal_unreachable`、`drcom.no_credentials`、`drcom.no_vlan`、`drcom.bad_password`、`drcom.no_session`、`drcom.evidence`、`drcom.quiet_hours`、`drcom.quiet_skip`、`drcom.disabled`、`drcom.wait_ipv4`、`drcom.force_login`、`drcom.once_lock`、`drcom.once_probe`、`drcom.skip_lock`、`drcom.retry` |
| `guardian-guard` | `src/guard.rs` | `guard.started`、`guard.strike`、`guard.recovered`、`guard.degraded`、`guard.curfew`、`guard.nudge_auth`、`guard.blocked`、`guard.unblocked`、`guard.config_invalid`、`guard.random_fallback` |
| `guardian-gate` | `src/disguise.rs` | `gate.started`、`gate.open`、`gate.closed`、`gate.mangle_restored`、`gate.lock_skip`、`gate.error` |
| `guardian-box` | `src/blackbox.rs` | `box.started`、`box.snapshot`、`box.snapshot_failed`、`box.archived`、`box.archive_skipped`、`box.archive_failed`、`box.heal`、`box.config_invalid`、`box.config_legacy` |
| `guardian-check` | `src/watchdog.rs` | `check.cooldown`、`check.recover_dry`、`check.recover`、`check.recover_failed`、`check.unverified`、`check.config_invalid`、`check.unreadable`、`check.heartbeat_ok`、`check.miss`、`check.skip` |
| `diag` | `src/diag.rs` | `diag.sample`（`debug`）、`diag.random_fallback` |
| `monitor` | `src/monitor.rs` | `monitor.ns_write_failed`、`monitor.write_failed` |
| `portal-block` | `src/openwrt.rs` | `portal.iptables_missing` |
| `apbridge` | `src/openwrt.rs` | `apbridge.attached`、`apbridge.failed`、`apbridge.restore_failed` |
| `wifi24off` | `src/openwrt.rs` | `wifi24off.off`、`wifi24off.failed` |
| 文件日志 | `src/edgedns.rs` | `edge.missing_conf`、`edge.bad_conf_line`、`edge.unknown_env`、`edge.offline`、`edge.resume`、`edge.pinned`、`edge.all_fail`、`edge.random_fallback` |

保留英文关键词用于兼容现场 `grep`：`authenticated OK`、`ALL-FAIL`、`GATE OPEN`、`GATE CLOSED` 等仍在正文中。

## 4. 限频

`util::log_gate(路径, 状态, 间隔秒)` 把 `<状态> <epoch>` 写入状态文件：**状态变化时必记，状态不变时同一间隔内只记一次**（首次必记）。`campus-drcom` 使用 `/tmp/campus-drcom.log-gate`，对等待 IPv4、禁用空转、静默跳过、互斥锁跳过做限频；`guard` 的 blocked 原因变化必记；`box.heal` 用 `/tmp/guardian-box.heal-gate` 限频 600 秒（restart 动作不变）；`monitor` 的 ns 写入失败与 monitor.json 写入失败各 600 秒一次；随机熵源退化用专门的 `rnd-gate` 3600 秒一次。

`edge-dns` 用 `$EDNS_RUN/.loggate.<key>` 做限频：`missing_conf`、`bad_conf`、`unknown_env`、`offline` 均 3600 秒一次；`all_fail`、`pinned` 属于关键事件每次都记；每次有效探测写入的 `debug` 过程日志不经过 syslog。

## 5. 日志轮转与容量

- `edge-dns` 文件日志超过 `EDNS_LOG_MAX_BYTES`（默认 262144 字节，即 256 KB）时滚动为 `.1`，只保留当前文件与 `.1` 两份，总上限约 512 KB；设为 0 关闭轮转。
- 其余服务的 syslog 进入 OpenWrt `logd` 的 8 MB 环形缓冲，容量以设备配置为准；`diag-log` 为 `debug` 级，不常开，定位完即停。清理缓冲可用 `logread -c`（或重启 `logd`/`rsyslogd`，按固件实际服务名）。
- 黑匣子会抓取 `syslog.tail`，高频 debug 采样开启时会占用缓冲，排查完请关闭 `diag-log`。

## 6. 隐私口径

- 日志只输出脱敏后的账号（`mask_id`：首字符 + `***`，如 `1***`），任何日志、安装输出与摘要都不打印密码。
- 黑匣子/认证留档提交前做凭据擦除：隐藏账户名与密码（`passwd=`、`password=`、`pwd=`、`userid=`、`username=`、`user=`、`account=`，含引号与表单写法）以及 `JSESSIONID`；**VLAN、`acip`、`acname`、校园内网地址、`gwmac` 等拓扑字段按现场约定允许回显和记录**。
- 公开仓库与日志分享前仍按 `AGENTS.md` 自查；隐私工具默认只输出 `文件:行 [标签]`，不回显命中值。