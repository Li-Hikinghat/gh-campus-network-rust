# 对外接口与命令行约定（Rust 版）

本文是 Rust 版 `campusnet` 对外接口的单一来源。状态字段、退出码、环境变量或安装摘要变化时同步更新本文与测试。

## 1. `edge-dns.status` 状态行契约

`$EDNS_STATUS`（默认 `/tmp/edge-dns.status`）每行一个 JSON，字段顺序固定，新增字段只追加在末尾：

```json
{"h":"<域名>","st":"pinned|failing|unpinned|silent|offline","ip":"<当前地址>","n":<连续失败轮数>,"c":<本轮实探数>,"sc":<决策分>,"iv":<节拍秒>,"po":<池大小>,"v":<近1小时切换次数>,"ts":<时刻>,"ch":"neutral","cv":0}
```

- `st`：只写 `pinned`（已钉住）、`failing`（本轮全不可达，保留旧钉住地址与状态）、`unpinned`（池为空或尚未钉住，直连上游）、`silent`（夜间静默未探测）、`offline`（无网静默未探测）。旧版 `ok`/`switched`/`dead` 已废弃，不再输出。
- `ip`：`pinned` 时是当前钉住地址；`silent`/`offline` 保留已钉住地址；`failing`/`unpinned` 为空字符串。
- `n`：连续失败轮数；`pinned` 为 0，`failing` 累计递增（Rust 版当前不自动解绑，连续失败只显示异常并保持旧钉住地址）。
- `c`：本轮实际探测的地址数（池内扫描 + 补池候选 DoH 探测，按尝试次数计）；静默/空池为 0。
- `sc`：当前地址决策分（0–100）；`failing`/`unpinned` 为 0。
- `iv`：兼容保留字段，Rust 版固定输出 `EDNS_IV_INIT`（默认 120）；探测由 cron 每分钟唤醒，不按 `iv` 调度。
- `po`：池内候选数；`v`：最近 1 小时窗口内的换址次数（记录在 `$EDNS_RUN/switch/<域名>`，重启归零）；`ts`：本轮时间戳。
- `ch`/`cv`：兼容保留字段，固定 `neutral` 与 `0`；Rust 版未实现域名变动分，面板与脚本应忽略其数值。
- Rust 版只支持 IPv4，不输出 sh 版的 `st6/ip6/...` IPv6 字段；面板按缺失处理。
- 只有完整跑完一轮才整体原子替换状态文件；脚本中断时面板继续显示上一轮。

## 2. `monitor.ns.json` 与健康结论

- `monitor-daemon` 慢刷新调用 `netstate::state(-1)`，将 JSON 原子写入 `$NET_JSON`（默认 `/tmp/monitor.ns.json`），内容含 `state`、`code`、`age` 等；写入失败每 600 秒记一次 `monitor.ns_write_failed`。
- `monitor-health` 从该文件取 `net/code/age`，因此 `net` 不再恒为 `unknown`；文件缺失才回退 `unknown`。
- 出口看门狗被暂停时（`$GUARD_BLOCKED_FILE`，默认 `/tmp/guardian-guard.blocked`，内容为 `install-hold` / `auth-lock` / `disabled` / `offload`），健康检查输出 `level=warn` 且标题为「出口看门狗暂停工作」，并注明原因；即使其余项均为正常也会升级为告警。

## 3. 命令行与退出码

- 全局：`campusnet --version` 或 `-V` 输出 `campusnet v<Cargo 版本>` 到 stdout 并退出 0；`campusnet -h` / `--help` / `help` 输出命令表到 stdout 并退出 0；无参数或未知命令输出用法到 stderr 并退出 64。
- 各子命令 `-h`/`--help` 输出到 stdout 并退出 0；参数缺失、缺值、未知选项或多余位置参数统一退出 64（stderr 给出原因）；运行失败退出 1（按具体命令语义）。
- 兼容入口 `campus-guard`、`disguise-gate`、`wb-blackbox`、`probe-watchdog` 仍按 `argv[0]`/子命令保留，但不出现在帮助命令表中，新脚本请使用 `campusnet net-guardian {guard|gate|box|check}`。
- `campusnet net-state.sh -w <state>`/`-t <秒>`：缺值或 `-t` 非纯数字退出 64；等待超时退出 124。
- `campusnet edge-dns`：无参数执行一轮；`--check-config` 只读校验环境变量范围与 conf 行格式（带行号）并打印生效参数，有错退出 1；`--version` 打印版本退出 0；`-h`/`--help` 退出 0；未知参数退出 64。
- `campusnet install`：`-h`/`--help` 退出 0；参数错误退出 64；`--dry-run` 只打印计划，不写任何文件、不执行 `uci` 或服务操作；实跑把步骤写入 `/tmp/campusnet-install-summary`，每行 `step=<步骤> status=ok|failed ts=<epoch>`，成功步骤依次为 `start`、`env-check`、`backup`、`install-scripts`、`gate-arm`、`credentials`、`wan-probe`、`campus-interface`、`portal-block`、`disable-idle`、`firewall-reload`、`campus-drcom`、`box`、`watchdog`、`route-switch`、`complete`，失败时追加 `step=failed status=failed`。
- `campusnet install` 的账号输出统一为 `mask_id`（首字符 + `***`），密码任何形式都不回显；VLAN、`acip`、`acname` 等按现场约定可回显。
- `campusnet privacy-audit [--verbose] [--quiet] [--history] [ROOT]`：越界参数退出 64，帮助退出 0；默认只输出 `文件:行 [标签]`，`--verbose` 才显示原值与来源行；根目录优先级为位置参数 > `PRIVACY_ROOT` > 当前目录；`--history` 同时扫描 `git log --all -p` 与历史中的二进制 blob。扫描覆盖手机号（含分隔符与 `+86`）、18/15 位身份证号、MAC（`:`、`-` 与点分，放行 `AA-BB-CC-DD-EE-FF` 等占位写法）、内网 IPv4/IPv6、本地用户目录、邮箱、密钥赋值（含引号与下划线前缀键名）、访问令牌与私钥；不按扩展名或 `tools/` 跳过文件，支持 UTF-16 文本。允许清单从 `<ROOT>/tools/privacy-allowlist.txt` 读取并带内置基线。有命中退出 1。
- `campusnet privacy-check [--staged] [--verbose]`：默认只输出 `文件:行 [黑名单]`（二进制 blob 为 `blob:<短哈希> [黑名单]`）不回显内容；`--verbose` 才显示命中行；未知参数退出 64；`PRIVACY_ROOT` 指定仓库根；黑名单匹配大小写不敏感并兼容 CRLF，暂存区与历史中的二进制 blob 也会单独扫描；`PRIVACY_REQUIRE_TERMS=1` 时缺少或空 `.privacy-terms` 直接失败退出 1，未设置时本地保持 `SKIP` 退出 0。
- 独立跨平台程序 `campusnet-privacy`（`src/bin/campusnet-privacy.rs`，复用 `src/privacy.rs`，仅依赖标准库）：支持 `campusnet-privacy privacy-audit [--verbose] [--quiet] [--history] [ROOT]` 与 `campusnet-privacy privacy-check [--staged] [--verbose]`，参数、环境变量、退出码与默认不回显口径和 `campusnet` 同名子命令一致；未知命令退出 64。
- `campusnet lan-gate` 无参数视为参数错误退出 64；`webui` 未知页面退出 64；`boot-order` 只接受空参数或 `--dry-run`，其余退出 64。

## 4. 布尔开关语义

`campusnet` 与 init 脚本统一按以下口径判断 `enabled` 等布尔值：`1`、`true`、`yes`、`on`、`enabled`（大小写不敏感）视为启用；`0`、`false`、`no`、`off`、`disabled` 或空视为关闭。`util::enabled_value`/`uci_enabled` 是唯一实现，`campus-drcom`、`guardian-check`、`portal-block` 等均调用它，不再各自比较字符串 `"1"`。

## 5. 环境变量与路径

- 所有运行期路径都通过环境变量读取（同一对读写方使用同一变量），常用项：
  - 看门狗：`GUARD_STATE`（默认 `/tmp/guardian-guard.state`）、`GUARD_HB`、`GUARD_CURFEW_STAMP`、`GUARD_BLOCKED_FILE`（默认 `/tmp/guardian-guard.blocked`）；
  - 闸门：`GATE_HB`、`GATE_STATE`、`GATE_LOCK`、`GATE_RESTORE_STAMP`、`GATE_FUNC_OUT`；
  - LAN 许可与锁：`LAN_GATE_HOLD_FILE`、`LAN_GATE_EPOCH_FILE`、`LAN_GATE_UPLINK_FILE`、`MONITOR_STOPPED`、`CAMPUS_DRCOM_LOCK`；
  - 监控：`NET_JSON`（默认 `/tmp/monitor.ns.json`）、`MONITOR_JSON`、`FAIL_FILE`、`SINCE_FILE`、`CRED_FILES`；
  - `netstate` 读取看门狗状态时使用 `NET_STATE_GUARD`，未设置时回退 `GUARD_STATE`。
- `edge-dns` 只读取 `src/edgedns.rs` 中 `EDNS_KEYS` 列出的 31 个 `EDNS_*` 变量（完整清单见 `scripts/edge-dns.env.example`），**不自动读取 `/etc/edge-dns.env`**；变量须写入 crontab 行或启动进程环境。未知 `EDNS_*` 会被忽略并以 `warn` 事件 `edge.unknown_env` 每小时提示一次（不打印值）。
- 配置文件校验：`guardian-box.conf` 非法数值记 `box.config_invalid` 并保留默认；`guardian-check.conf` 非法最大值记 `check.config_invalid`；`edge-dns.conf` 出错行在 `--check-config` 中带行号列出，运行期限频记 `edge.bad_conf_line`。

## 6. 隐私与脱敏口径

- 只隐藏**账户名与密码**：安装输出、日志、安装摘要、认证留档与黑匣子快照都使用 `mask_id` 或凭据擦除，不出现完整账号/密码。
- VLAN、`acip`、`acname`、校园内网 IP、`gwmac` 等拓扑字段允许回显，黑匣子允许记录；`JSESSIONID` 仍按凭据擦除以免会话被盗用。
- 隐私工具默认不回显命中值，只有显式 `--verbose` 才显示原值。本地黑名单 `.privacy-terms` 永不提交，CI 中按 `PRIVACY_REQUIRE_TERMS=1` fail-closed。`campusnet privacy-audit . --history` 与 `privacy-check` 同时覆盖工作树、暂存区、完整历史和其中的二进制 blob。
- CI 同时运行两套隐私检查：`.github/workflows/privacy.yml` 固定从旧提交取出旧版工具继续作为必需拦截项（旧版工作树审计、历史泛化模式扫描与旧版自检）；`.github/workflows/privacy-observe.yml` 构建并运行共享的 `campusnet-privacy` 新版审计（含历史）与自检，只输出结果和步骤摘要、不阻止合并，并把审计输出和运行信息保存为 `privacy-observe-result` artifact（保留 90 天）。

## 7. 手工步骤

`firewall.dsh`（封禁 UDP 3544 的 Teredo 转发/本机流量）不会被 `campusnet install` 自动安装或执行；需要时请手工运行 `campusnet firewall-dsh` 或将其加入启动脚本。安装器在开始与结束提示中都会列出该手工步骤。