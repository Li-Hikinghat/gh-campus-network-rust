# netscope：境外非白名单流量观察与限速

[返回项目首页](../README.md) · [部署手册](../SKILL.md) · [目录树](../TREE.md)

netscope 在路由器上用 `iptables`（legacy）与 `ipset` 区分“白名单/放行集合”和“其他境外 IPv4 地址”。`observe` 模式只统计各集合的包数与字节数，`enforce` 模式对“其他境外”流量按设备做令牌桶限速。当前实现只覆盖 IPv4 转发流量。Rust 版入口为 `campusnet netscope`，兼容包装 `/usr/libexec/netscope.sh` 由 `campusnet install` 生成。

## 1. 放行与限速策略

所有集合都按目的地址（入向按源地址）归类，规则顺序固定为：

1. `NS_WL`：白名单设备。支持静态 IP 列表与 `/tmp/dhcp.leases` 中的主机名动态匹配；命中的设备全部流量直接放行。
2. `NS_EDGE`：edge-dns 当前钉住的域名地址（`/etc/wb-pin.hosts` 与 `/etc/wb-pin.pool` 里的 IPv4 地址）。
3. `NS_BIG3`：静态放行网段（Apple、Microsoft；Cloudflare 不在放行范围内）。
4. `NS_CN`：国内 IPv4 网段（默认文件 `/etc/netscope/cn.txt`，由每日更新任务按下方节奏下载；备用源依次为大陆镜像站与境外镜像站）。
5. `NS_LOCAL`：本地与保留网段。

不在以上任何集合里的 IPv4 目的地址归为“其他境外”，在 `enforce` 模式下进入限速。限速只按 IP 集合归类，无法区分域名或协议。

## 2. 模式

| 模式 | 行为 |
| --- | --- |
| `observe` | 只挂统计规则，不丢包；`observe.csv` 里的 `pre_*` / `out_*` / `in_*` / `rep_*` 计数有效 |
| `enforce` | 对“其他境外”流量双向限速，默认每台设备 `10kb/s`、突发桶 `20kb` |
| `off` | 拆掉 netscope 的规则跳转，集合保留；可随时重新切回 `enforce` 或 `observe` |

`NS_LIMIT_MODE=perdevice` 时，出向按源 IP、入向按目的 IP 分别计费；`NS_LIMIT_MODE=global` 时所有非白名单设备共享同一条 hashlimit 桶。

### 每日更新流程

cron 在 03:47 启动 `daily`，先随机等待 0–3600 秒（`NS_DAILY_JITTER_MAX`），实际运行落在 03:47–04:47，即围绕 04:17 抖动 ±30 分钟。

1. **读外网状态码**：读取 net-state 状态，只有 `online` 才继续；否则每 30 分钟重读一次，最晚到 12:00（`NS_CN_DEADLINE_HOUR` / `NS_CN_DEADLINE_MINUTE`），到点仍不通就跳过当天，不再检测。
2. **本地 IPv6 检测**：只读 `/proc/net/if_inet6`（`NS_INET6_FILE`），看本地非回环接口（默认任意接口，可用 `NS_V6_IF` 限定）上有没有 scope 为全局且前缀属于 `2000::/3` 的地址；不向外发探测。
3. **IPv4 清单下载**：外网通后按 `NS_CN_URL` → `NS_CN_BACKUP_URLS` 顺序尝试（大陆备用站、境外备用站），校验有效条目数不少于 `NS_CN_MIN_ENTRIES` 后原子替换 `/etc/netscope/cn.txt` 并重建 `NS_CN`。全部不可达时冷却 60–120 秒（`NS_CN_COOLDOWN_MIN` / `NS_CN_COOLDOWN_MAX`）再按当前状态码确认外网在线后重试主站一次；仍失败则记录当天失败并跳过，现有 `cn.txt` 与集合保持不变。
4. **IPv6 清单下载**：检测到公网 IPv6 时按 `NS_CN6_URL` → `NS_CN6_BACKUP_URLS` 顺序下载并校验（不少于 `NS_CN6_MIN_ENTRIES`），原子替换 `/etc/netscope/cn6.txt`；只保存备用，不加入 IPv4 集合或规则。下载失败保留旧文件。
5. **连续失败标记**：某天所有 IPv4 更新源都失败时，在 `/etc/netscope/state/cn.fail_days` 记录时间戳与连续失败天数（相邻两次失败超过 36 小时按新的一轮从 1 重新计数）；连续 3 天及以上时面板在时间后面显示一行红色小字提示人工介入；任意一次下载成功后清除标记。外网不通被跳过的日期不写该文件，也不改变已有记录。

`update-cn` 是手动立即更新入口：先读一次状态码，只有在线才按同样的源切换与冷却重试流程执行；失败不会改动现有清单。`daily` 是 cron 使用的全流程入口。

## 3. 数据包路径与规则

1. **mangle `PREROUTING`**：在 `UA3F` 跳转之前插入 `-i br-lan -p tcp -j NS_ENF_SKIP`。
   - `NS_ENF_SKIP` 依次匹配 `NS_WL` 源地址、`NS_EDGE` 目的地址、`NS_BIG3` 目的地址、`NS_CN` 目的地址、`NS_LOCAL` 目的地址，命中则 `RETURN`（继续走后面的 `UA3F`）。
   - 全部不命中时 `ACCEPT`，结束 mangle 表处理（跳过 `UA3F`）。
2. **filter `FORWARD`**：最前面两条跳转分别是 `-o br-lan -j NS_ENF_IN` 与 `-i br-lan -j NS_ENF_OUT`。
   - `NS_ENF_OUT` 按 `srcip`、`NS_ENF_IN` 按 `dstip` 每设备限速；两个链都先按 `NS_WL → NS_EDGE → NS_BIG3 → NS_CN → NS_LOCAL` 逐个放行，再用 hashlimit 丢弃超出额度的包。
   - `burst` 是令牌桶容量：长期平均 `NS_LIMIT_RATE`，允许一次 `NS_LIMIT_BURST` 的突发后再回落到平均速率。
3. **ipset 集合**：`NS_CN`、`NS_LOCAL`、`NS_BIG3`、`NS_EDGE`、`NS_WL`、`NS_DEV_OUT`、`NS_DEV_IN`。
   - 前五个由 `sync` 用“临时集合 + 条目数校验 + `ipset swap`”原子重建。
   - `NS_DEV_OUT` / `NS_DEV_IN` 维护 DHCP 租约与白名单设备的成员，供 observe 模式统计按设备计数。

## 4. 文件清单

| 仓库文件 / 路由位置 | 路由器路径 | 用途 |
| --- | --- | --- |
| `src/netscope.rs` | `/usr/bin/campusnet netscope` | 主程序（`sync` / `tick` / `observe` / `enforce` / `off` / `down` / `daily` / `update-cn` / `status`） |
| 安装器生成的兼容包装 | `/usr/libexec/netscope.sh` | 转调 `campusnet netscope "$@"` |
| `scripts/netscope.env.example` | `/etc/netscope.env` | 白名单、放行网段、限速参数、更新源与每日更新节奏 |
| 安装器生成的 init 脚本 | `/etc/init.d/netscope` | 开机启动时 `sync`，停止时 `down` |
| 安装器生成的 fw3 include | `/etc/firewall.netscope.dsh` | 防火墙重载后重新 `sync` |
| — | `/etc/netscope/cn.txt` | 国内 IPv4 网段清单（由 `netscope daily` / `update-cn` 下载） |
| — | `/etc/netscope/cn6.txt` | 国内 IPv6 网段清单（本地检测到公网 IPv6 时下载，只保存） |
| — | `/etc/netscope/phase` | 当前模式，内容为 `observe` / `enforce` / `off` |
| — | `/etc/netscope/data/` | `observe.csv`、`devices.csv`、`events.log` |
| — | `/etc/netscope/state/` | `cpu.prev`、`edge.md5`、`wl.md5`、`cn.updated`、`cn.fail_days`、`cn6.updated` |

持久化入口：

- UCI include：`firewall.netscope`，`type=include`、`path=/etc/firewall.netscope.dsh`、`reload=1`、`enabled=1`。
- init 自启：`/etc/init.d/netscope enable`。
- 计划任务：

```sh
* * * * * /usr/libexec/netscope.sh tick
47 3 * * * /usr/libexec/netscope.sh daily
```

`tick` 每分钟同步 `NS_EDGE`、`NS_WL`、`NS_DEV_OUT`、`NS_DEV_IN` 并写状态 CSV；`daily` 每日按抖动窗口、外网状态门控、多源回退与冷却重试流程下载国内网段并重建 `NS_CN`。

## 5. 日常运维

```sh
/usr/libexec/netscope.sh status       # phase、集合条目与内存、相关规则
/usr/libexec/netscope.sh off          # 临时关闭限速（只拆规则跳转，集合保留）
/usr/libexec/netscope.sh enforce      # 重新启用限速
/usr/libexec/netscope.sh sync         # 改完 /etc/netscope.env 后立即生效
/usr/libexec/netscope.sh daily        # 手动跑一次每日更新全流程（抖动、等待外网、多源回退）
/usr/libexec/netscope.sh update-cn    # 外网在线时立即刷新国内 IPv4 网段（必要时一并刷新 IPv6 清单）
/usr/libexec/netscope.sh tick         # 手动跑一次统计与集合同步
```

改白名单：编辑 `/etc/netscope.env` 的 `NS_WL_IPS` 或 `NS_WL_HOSTNAMES`，保存后执行 `sync`；新租约在下一分钟 `tick` 自动纳入 `NS_WL`。改限速：编辑 `NS_LIMIT_RATE` / `NS_LIMIT_BURST` / `NS_LIMIT_MODE` 后执行 `sync` 重建规则。

### 验证

```sh
cat /etc/netscope/phase                          # enforce / observe / off
/usr/libexec/netscope.sh status                  # 集合与规则
ipset list NS_WL | sed -n '/Members:/,$p'        # 白名单成员
iptables -t mangle -S PREROUTING                 # NS_ENF_SKIP 位于 UA3F 之前
iptables -S NS_ENF_OUT ; iptables -S NS_ENF_IN   # hashlimit 限速规则
ls -l /proc/net/ipt_hashlimit/                   # 存在 NS_IN、NS_OUT
iptables -v -n -L NS_ENF_OUT | head -12          # 白名单 RETURN 计数随上网增长
tail -3 /etc/netscope/data/observe.csv | cut -d, -f1-11
tail -5 /etc/netscope/data/events.log
```

`enforce` 模式下观察计数组（`NS_OBS_*`）不挂载，`observe.csv` 里的 `pre_*` / `out_*` / `in_*` / `rep_*` 计数为 0；判断限速是否命中看 `iptables -v -n -L NS_ENF_OUT` / `NS_ENF_IN` 的丢弃行计数，以及 `/proc/net/ipt_hashlimit/NS_OUT`、`NS_IN` 的设备条目。

### 完全卸载

```sh
/usr/libexec/netscope.sh down
for spec in "-t mangle PREROUTING -i br-lan -p tcp -j NS_ENF_SKIP" \
            "-i br-lan -j NS_ENF_OUT" "-o br-lan -j NS_ENF_IN"; do
  while iptables $spec -D 2>/dev/null; do :; done
done
for chain in NS_OBS_PRE NS_ENF_SKIP NS_OBS_OUT NS_OBS_IN NS_OBS_REP NS_ENF_OUT NS_ENF_IN; do
  iptables -t mangle -F "$chain" 2>/dev/null; iptables -F "$chain" 2>/dev/null
  iptables -t mangle -X "$chain" 2>/dev/null; iptables -X "$chain" 2>/dev/null
done
for set_name in NS_CN NS_LOCAL NS_BIG3 NS_EDGE NS_WL NS_DEV_OUT NS_DEV_IN; do
  ipset destroy "$set_name" 2>/dev/null
done
uci -q delete firewall.netscope && uci commit firewall
/etc/init.d/netscope disable 2>/dev/null
crontab -l 2>/dev/null | grep -v '/usr/libexec/netscope\.sh' | crontab -
/etc/init.d/cron restart
rm -f /etc/netscope.env
rm -rf /etc/netscope
```

`/usr/libexec/netscope.sh`、`/etc/init.d/netscope`、`/etc/firewall.netscope.dsh` 由 `campusnet install` 生成，卸载 netscope 功能时保持它们即可（不启用就不生效）；如需彻底移除，重新执行 `campusnet install` 或手工删除这三个文件。

## 6. 注意事项

- **仅 IPv4 规则**。路由器没有全局 IPv6 地址与 IPv6 默认路由时，iptables 规则覆盖全部实际出网流量；启用 IPv6 后需要另行补 ip6tables 规则。
- 白名单设备完全不限速；规则按源/目的 IP 命中 `NS_WL` 直接放行。
- 手机靠 DHCP 租约主机名匹配。设备开启随机 MAC 导致租约主机名变化时，`NS_WL` 会漏掉它，需要把新主机名加入 `NS_WL_HOSTNAMES` 并执行 `sync`。
- 未被任何集合覆盖的境外 IPv4（包括 Cloudflare、未收录的域名地址和代理节点地址）全部进入限速；`NS_CN` 是每日更新的国内网段，不是“国内域名清单”。
- `ct` 与 `conntrack_max`、`tick_ms` 等字段写入 `observe.csv` 便于观察性能影响；CSV 超过 `NS_CSV_MAX_BYTES` 时轮转为 `.1`。
- `NS_CN` 文件下载失败或校验条目少于 `NS_CN_MIN_ENTRIES` 时保留旧集合，不覆盖现有规则；IPv6 清单校验门槛为 `NS_CN6_MIN_ENTRIES`。
- 每日更新源与节奏都可在 `/etc/netscope.env` 调整：`NS_CN_URL` / `NS_CN_BACKUP_URLS` / `NS_CN6_URL` / `NS_CN6_BACKUP_URLS`、`NS_DAILY_JITTER_MAX`、`NS_CN_COOLDOWN_MIN` / `NS_CN_COOLDOWN_MAX`、`NS_CN_DEADLINE_HOUR` / `NS_CN_DEADLINE_MINUTE`。
- 面板时间后面的红色小字来自 `monitor.rs` 生成的 `cnnote` 字段，依据 `/etc/netscope/state/cn.fail_days` 的连续失败天数（≥3）显示；它不参与“为什么没网”的横幅判定。
