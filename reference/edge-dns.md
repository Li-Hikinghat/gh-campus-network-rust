# EdgeDNS：DNS 钉住（评分 + 多 A）规则、坑与验证

> **Rust 版说明**：本仓库是 `gh-campus-network` 的 Rust 版。全部功能用 Rust（std-only）重写为单二进制 `campusnet`，源码位于 `src/`，通过 `Cargo.toml` 与 `scripts/build-router.sh` 构建。部署与调用按 Rust 版实现：使用 `campusnet edge-dns`（源码 `src/edgedns.rs`，兼容包装 `/usr/libexec/edge-dns.sh` 由 `campusnet install` 生成），配置为 `scripts/edge-dns.conf.example` 与 `scripts/edge-dns.env.example`（后者只列出环境变量名；Rust 版只读进程环境变量，不读 `/etc/edge-dns.env`）。
>
> **Rust 版能力边界**：当前只支持静态 IPv4 候选——不自动从 DoH 给空候选建池、不实现域名变动分（`ch`/`cv` 仅兼容保留）、自适应节拍（`iv` 固定 `EDNS_IV_INIT`）、池收缩/变动扩池、DoH 预算与重复应答计数、IPv6 双栈；配置文件要求第三段至少一个合法 IPv4 候选，坏行会跳过并在 `--check-config` 中带行号报错。探测节拍由 cron 每分钟唤醒；扫池分档并发、批间冷却、DoH 补池（当前全挂或池小于下限时）与多 A 下发为现有实现。
>
> 本文 §1、§2、§8.1–§8.8、§9、§11、§12 的判定方法与坑来自 2026-12 在一台 ImmortalWrt 21.02 上的实测总结，两版通用；§3–§7、§8.9、§8.10、§10 已按 Rust 版实际行为改写，规则总表以 `src/edgedns.rs` 与 `scripts/edge-dns.env.example` 为准。

## 1. 先判定：污染、IP 黑洞、还是 SNI 封锁（不判定就动手，大概率白做）

三者现象都是"打不开"，修法却相反——判错一次，做的是**负功**。顺序固定：先判污染，再判封锁层级，最后才决定要不要钉。

### 1.1 第一步：判"污染"——明文 UDP 53 与加密 DoH 对比

投毒只发生在明文 DNS 链路上。同一台机器、同一时刻，两条路径分别解析同一个域名：

```sh
h=target.example.com
# 明文（走校园网出口，可能被投毒）
nslookup "$h" 127.0.0.1 | awk '/^Address/{printf "%s ",$3}'; echo
# 加密（链路改不了应答内容）
curl -s "https://doh.pub/dns-query?name=$h&type=A" -H 'accept: application/dns-json' \
  | sed -n 's/.*"data":"\([0-9.]*\)".*/\1/p' | tr '\n' ' '; echo
```

| 现象 | 结论 | 下一步 |
|---|---|---|
| 两列一致 | 未被污染 | 跳到 §1.2，卡点在可达性或 SNI |
| 两列不同，且明文应答落在**无关大站网段** | **投毒** | 用 DoH 的结果当候选，但**必须**过 §1.2 |
| 明文无应答/超时 | 链路阻断或解析器故障 | 先修解析器，别急着钉 |

判读经验：投毒应答常落在 Facebook（`69.171.x` / `31.13.x`）、Twitter（`104.244.4x.x`）这类与目标毫无关系的段上，且会**跨域名串位**——查 A 域名返回的却是 B 域名的真地址。看到"域名与 IP 归属明显不匹配"，基本就是投毒，不要当成上游解析器抽风重试。

**投毒 ≠ 钉住能救。拿到真实 IP 只完成了一半**，另一半在 §1.2。

### 1.2 第二步：判"封锁层级"——同 IP 只换 SNI

用**同一个 IP、只换 SNI**做控制变量。`curl --resolve`（或 `--connect-to`）能在保持 SNI/Host 不变的前提下改目的地：

```sh
IP=<DoH 拿到的真实 IP>
for sni in target.example.com cdn.example.net; do
  curl -sSI -o /dev/null -m 8 --connect-timeout 5 \
    --resolve "$sni:443:$IP" "https://$sni/robots.txt" \
    -w "$sni code=%{http_code} tls=%{time_appconnect}\n" || echo "$sni 失败 rc=$?"
done
```

（不用 `openssl s_client`：busybox 固件上常常没有 `timeout`，会卡住；curl 自带超时，且顺带验了证书是否属于该域名。）

| 现象 | 结论 | 本方法 |
|---|---|---|
| 同 SNI、换 IP 结果不同 | **IP 级封锁** | ✅ 有效 |
| 同 IP、换 SNI 结果不同 | **域名级（SNI）封锁** | ❌ 无效，只能代理 |
| 所有 IP、所有 SNI 都不通 | 整域封锁/路由不可达 | ❌ 无效 |

判据盯 `rc` 和 `%{time_appconnect}`，不要盯 `time_connect`（见 §8.4）：`rc=28` 且 `tls=0.000000` = 连上了但握手没走完，是典型 SNI 被吃；`rc=0` 即使 HTTP 状态是 403/404/500 也证明**整条 TLS + HTTP 往返是通的**。

实测经验：CDN 主站常是 IP 级（一批边缘节点里有的黑洞、有的正常），站点前端/API 常是 SNI 级（TCP 能连、TLS 被 RST 或静默丢包）。同一个站点不同子域可能分属两类——先测再配。

### 1.3 第三步：只有判成 IP 级才往下走

判成 SNI 级就停手——钉住只是把客户端指向同一个会被拦的 SNI，除了增加维护成本没有任何收益。

**2026-12 实测案例（脱敏，SNI 级）**：某站点 CDN 后缀未被拦、主域与 API 域被拦。同一台机器、同一个边缘 IP、同一分钟：

| SNI | 结果 |
|---|---|
| `k.<cdn 后缀>` | `rc=0`，HTTP 404，TLS 0.149 s |
| `static.<cdn 后缀>` | `rc=0`，HTTP 500，TLS 0.267 s |
| `<主域>` | `rc=28` 超时，TLS 从未建立 |
| `api.<主域>` | `rc=28` 超时，TLS 从未建立 |

同期 DNS 侧：主域、API 域、登录域三个都被投毒，CDN 域解析正常。**结论：IP 是真的、可达的，被拦的是 SNI。** 这种组合下把 DoH 的真实 IP 钉进 hosts 不会有任何改善——客户端 ClientHello 里的 SNI 仍然是主域，一样被吃。能通只能改变 SNI 与落点本身（本地反代 / 代理），不是 DNS 能解决的问题。

## 2. 原理与边界

- 只改 **A 记录**：客户端仍然直连目标，TLS 证书仍是目标站签发的，不装 CA、不解密流量。
- 只在**解析层**生效：设备必须真的用这台路由器当 DNS。客户端自带 DoH、或本机有第二个解析器/加速器时，可能被绕过（见 §9）。
- 不改善带宽：它只解决"连不上/连到死 IP"，不解决"跨境链路慢"。
- **只在"有网"时工作**：前置闸走 `/usr/libexec/net-state.sh`，`online` 之外（`captive` 被门户劫持、`offline`、`unknown`、`curfew`）一律跳过本轮。原因是断网/未认证时探针必然全灭，会被读成"这些 IP 都死了"——白探测。跳过时把 `status` 全部标成 `offline`（面板显示「无网」，不探测、不动 hosts/state，保留当前 IP 与池信息）。临时关掉：`EDNS_REQUIRE_NET=0`。夜间静默窗口（`EDNS_NIGHT_QUIET=HH-HH`）同理，状态标 `silent`。
- 选路策略：每个地址按「延迟 30% + 速度 70%」打分，按分排序择优；hosts 写「当前钉住 IP + 近期验证过的候选」多条 A（客户端侧多 A 池）。

## 3. 评分与池规则（Rust 版实现）

- **原始分** = `EDNS_W_LAT`（默认 30）× 延迟分 + `EDNS_W_SPD`（默认 70）× 速度分：
  - 延迟分：≤`EDNS_LAT_FAST`（80 ms）满分、≥`EDNS_LAT_SLOW`（1200 ms）零分，线性插值；
  - 速度分：≤`EDNS_SPD_SLOW`（8 KB/s）零分、≥`EDNS_SPD_FAST`（800 KB/s）满分，线性插值；响应 <512 B 时速度记 0，未测速的可用地址速度分按中性 50 计。
- **测速**：池内多于 1 个候选时对可达候选串行测速（`--range 0-<EDNS_MEASURE_BYTES-1>`，默认 16384 字节，`EDNS_MEASURE_TIMEOUT` 默认 12 秒）；测速成功用测速延迟与速度重算分数，否则用首探延迟加中性速度分。
- **探测判据**：评分表里超时记录 >0 的地址只做 `GET` 前 1 KB；无超时记录的地址先 `HEAD`、失败再 `GET` 前 1 KB。`curl` 返回码为 0 即算通，不看 HTTP 状态码。
- **二次确认**：当前钉住地址只做一次首探；扫描到的其他候选在父线程回收结果后按池顺序串行再探一次，两次都通才可达。
- **池规则**：首轮用 conf 第三段候选播种池；池大小不超过 `EDNS_POOL_MAX`（默认 16）。每轮结束若池超过 `EDNS_POOL_MAX`，保留本轮最佳地址并优先用 conf 种子补齐到上限后截断；若本轮全不可达且池小于 `EDNS_POOL_MIN`（默认 4），按 conf 顺序补候选直到下限。
- **DoH 补池**：仅当本轮全不可达或池小于 `EDNS_POOL_MIN` 时，依次询问 `EDNS_DOH` 与 `EDNS_DOH_ALIYUN` 的 A 记录；若仍无可用地址，则对池外新候选逐个探测（同样做一次首探 + 二次确认），找到可用即加入池并钉住，最多确认到池下限/有可用为止。
- **失败回落**：当前地址不通时按本轮评分在池内选最高分地址并钉住；全池不可达时写 `ALL-FAIL` 告警并标 `failing`，连续失败轮数写入 `$EDNS_RUN/failrounds/<域名>`。**Rust 版当前不自动解绑，也不做退避**；`unpinned` 用于池为空（无候选）的域名。
- **不计入/未实现**：Rust 版没有分组赋分、测点老化、每 3 轮淘汰、域名变动分、自适应节拍与池收缩；`EDNS_IV_INIT` 只作为状态行 `iv` 的输出值。
- **冷却与并发**：每批最多 `EDNS_PROBE_BATCH`（默认 3）个不同 IP，批间用 `rand_range(EDNS_PROBE_COOLDOWN_MIN, EDNS_PROBE_COOLDOWN_MAX)` 随机冷却（默认 3–7 秒，最小值小于 1 时按 1 处理）；同一 IP 本轮不重复计数/冷却。池（含当前钉住地址）≤11 为小池：当前地址串行、首个候选串行、其余最多 3 路分批并发；>11 为大池：每批 4–6 路随机并发。冷却在派发批次前由父线程累计统一等待；并发只用于首探，测速始终串行。
- **DoH 源**：`EDNS_DOH`（默认 `https://doh.pub/dns-query`）与 `EDNS_DOH_ALIYUN`（默认 `https://dns.alidns.com/resolve`），以 `accept: application/dns-json` 查询 A 记录。

## 4. 客户端侧多 A 池（只下发验证过的地址）

- `rebuild_hosts` 为每个当前钉住域名写 hosts：**当前钉住 IP 排第一**，其后按池顺序列出最近 `EDNS_MULTI_A_MAX_AGE`（默认 3600 秒）内有过成功探测/测速记录的池内候选；从未成功、只有超时记录或超过年龄上限的地址不下发（`0` 关闭年龄上限，回退为全池）。池为空的域名不写 hosts（直接上游解析）。
- `dnsmasq` 一次应答返回全部 A 记录，按查询轮转顺序（无优先级字段，轮转顺序不可控）——所以只把验证过的地址放进池。
- hosts 内容有变化时原子重写并 `/etc/init.d/dnsmasq reload` + `killall -HUP dnsmasq`（`EDNS_NO_RELOAD=1` 或 `EDNS_DRY=1` 时跳过；`EDNS_DRY=1` 时 hosts 写到 `$EDNS_RUN/dry/hosts`）。
- 被标记为 `failing` 的域名保持旧钉住地址（Rust 版不自动解绑），但若本轮无可用地址，hosts 里仅保留已钉住的那一条。

**客户端差异**：Chrome / Firefox 等浏览器连接失败后会尝试后续 A 记录；`curl` 等简单客户端可能只连首地址。自带 DoH / 私有 DNS 的客户端会完全绕过路由器解析，不在本机制覆盖范围。

## 5. 状态行契约

`$EDNS_STATUS`（默认 `/tmp/edge-dns.status`）每行一个 JSON，字段顺序固定，新增字段只追加在末尾：

```json
{"h":"<域名>","st":"pinned|failing|unpinned|silent|offline","ip":"<当前地址>","n":<连续失败轮数>,"c":<本轮实探数>,"sc":<决策分>,"iv":<节拍秒>,"po":<池大小>,"v":<近1小时切换次数>,"ts":<时刻>,"ch":"neutral","cv":0}
```

- `st` 只写 `pinned` / `failing` / `unpinned` / `silent` / `offline`，与面板词表一致；旧版 `ok`/`switched`/`dead` 已废弃。
- `c`：本轮实际探测的地址数（池内扫描加补池候选探测）；`v`：近 1 小时换址次数（记录在 `$EDNS_RUN/switch/<域名>`，重启归零）。
- `iv` 固定输出 `EDNS_IV_INIT`（默认 120）；`ch`/`cv` 为兼容保留字段，固定 `neutral` 与 `0`（Rust 版未实现域名变动分与自适应节拍）。
- Rust 版只支持 IPv4，不输出 `st6/ip6/...` 等 IPv6 字段。
- 只有完整跑完一轮才整体替换状态文件；脚本中断时面板继续显示上一轮。完整字段语义见 `reference/interfaces.md`。

要明细就手工探一轮（只测不改）：

```sh
for ip in <候选1> <候选2> <候选3>; do
  curl -sSI -o /dev/null -m 8 --connect-timeout 4 \
    --resolve <host>:443:$ip https://<host>/robots.txt \
    && echo "$ip OK" || echo "$ip FAIL"
done
```

## 6. 部署

```sh
# /usr/libexec/edge-dns.sh 由 campusnet install 生成，无需拷贝
cp scripts/edge-dns.conf.example /etc/edge-dns.conf      # 按 §1 的判定结果填种子候选
touch /etc/edge-dns.hosts /etc/edge-dns.state /etc/edge-dns.pool
uci add_list dhcp.@dnsmasq[0].addnhosts='/etc/edge-dns.hosts'
uci commit dhcp
/etc/init.d/dnsmasq reload
( crontab -l 2>/dev/null | grep -v '/usr/libexec/edge-dns\.sh'
  echo '* * * * * /usr/libexec/edge-dns.sh' ) | crontab -   # 先清旧行，重复执行也只有一条
/etc/init.d/cron restart
EDNS_DRY=1 /usr/libexec/edge-dns.sh    # 干跑：落点前移到 /tmp/edge-dns/dry，不碰线上
/usr/libexec/edge-dns.sh               # 实跑
```

**现场路径与默认值不同时不要改程序**：Rust 版只从进程环境变量读取 `EDNS_*`，**不读 `/etc/edge-dns.env`**。把变量写在 crontab 那一行，例如沿用现场已有的 `/etc/wb-pin.*` 文件名：

```sh
( crontab -l 2>/dev/null | grep -v '/usr/libexec/edge-dns\.sh'
  echo '* * * * * EDNS_CONF=/etc/wb-pin.conf EDNS_STATE=/etc/wb-pin.state EDNS_HOSTS=/etc/wb-pin.hosts EDNS_POOL=/etc/wb-pin.pool EDNS_STATUS=/tmp/dns-pin.status /usr/libexec/edge-dns.sh' ) | crontab -
```

注意：`EDNS_STATUS` 若指向旧状态文件，面板无需改配置即可读到新数据；状态行里 `po` 是池大小、`v` 是近 1 小时切换次数。可调项共 31 个 `EDNS_*`，全在 `scripts/edge-dns.env.example`（路径、日志轮转、池、探测/测速刻度、冷却、夜间静默、DoH 源），且必须写在 crontab 行或进程环境里。上线前可先跑 `campusnet edge-dns --check-config`（只读，不探测、不改文件），它会打印生效参数并逐行报 `edge-dns.conf` 的格式错误。

## 7. 验证

```sh
campusnet edge-dns --check-config        # 只读校验环境变量范围与 conf 行格式
cat /tmp/edge-dns.status                 # 每行一个域名：st / ip / sc / iv / po / v / ch / cv / ts
awk 'NF==2' /etc/edge-dns.hosts | sort  # 多 A：同一域名应有多行
nslookup <域名> 127.0.0.1               # 返回当前钉住 IP + 近期验证候选（不是全池/坏 IP）
tail -n 30 /tmp/edge-dns.log            # 一轮摘要、切换（edge.pinned）、全失败（edge.all_fail）、配置错误
```

> Rust 版 `edge-dns` 只写文件日志，**不写 syslog**；`logread | grep edge-dns` 无输出属正常现象。日志格式、级别与轮转见 `reference/logging.md`（默认 256 KB，滚动保留 `.1`，最多两份）。

面板：`/monitor/` 的 DNS 钉住卡与详情页（`detail.html`）直接读取状态行；详情页「当前IP池大小」读 `po`，「IP更换」显示近 1 小时切换次数（`X 次/时`），`st=offline` 显示「无网」。

## 8. 坑（都踩过）

### 8.1 `ubus call dnsmasq reload` 可能不存在

某些固件返回 `Command failed: Method not found`，不要把它当主路径。

### 8.2 `/etc/init.d/dnsmasq reload` 不重读 addn-hosts

实测：往 addn-hosts 里加一条新记录后 `reload`，查询不到；`restart` 才能查到。只有 `kill -HUP $(pidof dnsmasq)` 会重读 hosts 文件。

### 8.3 新加入的域名可能被旧缓存压住

即使 HUP，若该域名在加入钉住之前已经被解析过（dnsmasq 缓存里有 CNAME/A 链），新加的 hosts 记录可能不生效。脚本的处理：HUP 后逐条校验，**校验失败就 restart 一次兜底**。

### 8.4 只测 TCP 会被透明代理骗过

开了 UA3F（TPROXY 透明代理）时，本机所有 TCP 都由它终结再重发，`curl -w '%{time_connect}'` 量到的是**到路由器的距离**，不是到目标的 RTT。所以探针必须发**完整 HTTPS 请求**（`--resolve` + 真 URL），不能只看 connect 是否成功。

```sh
iptables -t mangle -S | grep UA3F
# -A PREROUTING -p tcp -j UA3F
# -A OUTPUT     -p tcp -j UA3F_OUTPUT     ← 路由器本机发出的连接也被本地终结
```

2026-12 实测：路由器上跑 `curl`，即使目标在境外，`%{time_connect}` 恒在 **0.5 ms** 量级。判读只看 `rc` 与 `%{time_appconnect}`：

| 观测 | 含义 |
|---|---|
| `rc=0`（哪怕 HTTP 403/404/500） | 解析 + 连接 + TLS + HTTP 全程走通 |
| `rc=28` 且 `tls=0.000000` | 连上了但握手没开始/被吃；**别据此说 IP 不可达** |
| `rc=35` | 握手阶段被中断（多为 SNI 命中后 RST） |

要真实 RTT 就从 LAN 内另一台机器测，或接受"UA3F 在路径上"这个前提，只做通/不通判断。

### 8.5 TTL=0 是好事，也是代价

hosts 记录经 dnsmasq 返回时 TTL=0：变更立即生效（客户端不缓存），代价是每次连接都查一次 DNS。本地解析实测中位 1.5 ms，可以忽略；但如果上游解析很慢，TTL=0 会放大延迟。

### 8.6 busybox 的几个坑

- `pgrep -x` 不可靠（可能直接不识别），判断进程用 `pidof`。
- `sleep 0.3` 不支持小数，只能整秒。
- `date +%s%N` 不返回纳秒，计时用 `time` 或外部工具。
- `diff <(...)` 不支持进程替换，先解包到 /tmp 再比。
- 没有 `stat` 的固件上不要用 `mtime` 判断锁是否过期，改为写时间戳文件。

### 8.7 并发与抖动

cron 与手动执行可能撞车：用 `mkdir` 锁。切换要"当前 IP 可用就不动"，否则每次探测都重建 hosts，DNS 抖动。

可达性探测（probe）的并发只作用于 probe，测速（measure）始终串行。池大小（含当前钉住地址）分两档：

- **小池（≤11）**：最多 3 路并发，尽量少并发——当前钉住地址串行探测；扫池先串行试首个候选，失败后剩余候选按最多 3 路分批并发。
- **大池（>11）**：扫池每批并发数在 4–6 之间由 `/dev/urandom` 真随机取（读取失败保底 4），剩余候选不足一批时不补位。

节拍冷却由父线程串行处理：派发一批并发前，按批内 IP 顺序累计应等待时长并统一 sleep，worker 内不再等待。并发批只做每候选的首探；回收结果后，父线程按池顺序对首探通过的候选串行再探一次作为二次确认，两次都通才算可达。评分表由父进程统一读写，探测线程不直接写文件；curl 子进程同步回收，探测不产生临时文件。

### 8.8 探针必须小，超时要可调

`GET 首页` / `manifest.json` 在被限速的线路上（实测 40–50 KB/s）会在超时内跑不完，被误判成"不可达"，于是每轮重钉一次 + 一次 dnsmasq HUP，形成抖动。探针只判可达性：只看 curl 返回码（rc=0 即算通，任何 HTTP 响应都算可达），不看 HTTP 状态码；超时用 `EDNS_PROBE_TIMEOUT`（默认 8 s）调。

- 新地址 / 无超时记录的地址：先 HEAD，失败再 GET 前 1 KB。
- 评分表里超时记录计数 >0 的地址：跳过 HEAD，只做 GET 前 1 KB。

### 8.9 连续失败的处理（Rust 版）

Rust 版当前没有“连续 N 轮后解绑并退避”的状态机：当前地址与池内候选全不可达时，状态行写 `st=failing`、`n` 累计连续失败轮数，告警日志写 `edge.all_fail`，同时保留 `state` 中的旧钉住地址与 hosts 中的旧条目，下一轮继续尝试探测（有可用候选即自动恢复 `pinned`）。池为空的域名才写 `unpinned` 并回退上游解析。`EDNS_FAIL_ROUNDS`、`EDNS_BACKOFF` 等 sh 版变量 Rust 版不读取。

### 8.10 落点：哪些在闪存、哪些在 tmpfs

| 类别 | 文件 | 介质 | 重启后 |
|---|---|---|---|
| 需跨重启保留 | `conf` / `state` / `hosts` / `pool` | `/etc`（overlay） | 保留 |
| 一次性 | `status` / `log` / `log.1` / `lock` / 评分记录 / 换址记录 / 失败轮数 / 日志限频门控 | `/tmp/edge-dns/`（tmpfs） | 清空 |

`EDNS_*` 环境变量只改路径、不改介质：把 `state` 指到 `/etc/wb-pin.*` 仍在 overlay 上。别为了省写入把 `state` 迁到 `/tmp`——代价是重启后所有域名一起回落上游解析，直到下一轮探测。`EDNS_DRY=1` 时 state/hosts/pool/status/log 全部改写到 `$EDNS_RUN/dry/`，不会碰线上文件。

## 9. 客户端侧三个隐形坑

### 9.1 第二个解析器会绕过钉住

Windows 上如果存在第二个 DNS（例如热点/ICS 虚拟网卡残留 `192.168.137.2`），解析可能走它，路由器钉住完全看不到效果。判别：向一个**不存在的 IP** 发 DNS 查询，如果还能收到应答，说明链路上有拦截/改写。

### 9.2 加速器的 DNS 优选会盖掉钉住

游戏加速器（网易 UU、外星仔等）常带"DNS 优选"：驱动层拦截特定域名，返回它自己的 IP 列表。表现：路由器本地查是 A，客户端查是另一批 B。此时本方法对那批域名无效，两者互斥——要么关加速器，要么让它接管。

### 9.3 IPv6 DNS 造成 2 秒白等

路由器通过 RA/DHCPv6 把 ULA（如 `fdba:xxxx::1`）作为 DNS 下发，但客户端到该地址不通时，Windows 每次解析先等 IPv6 超时（2 s）再回落 IPv4。判别：客户端 `ping -6 <ULA>` 不通，但路由器 `ping6 <客户端 ULA>` 通。修复（只停 DNS 通告，保留地址自动配置）：

```sh
uci set dhcp.lan.ra_dns='0'
uci set dhcp.lan.dhcpv6='disabled'
uci commit dhcp && /etc/init.d/odhcpd restart
```

已经缓存的旧 DNS 条目要等客户端重启/重连 Wi-Fi 才消失。

## 10. 故障注入测试（验证自愈）

```sh
# 把某个域名钉住的地址改成不可达地址（state 与 hosts 都改），HUP 生效后再跑脚本
HOST=target.example.com
sed -i "s#^$HOST .*#$HOST 192.0.2.1#" /etc/edge-dns.state
sed -i "s#^[0-9.]* $HOST\$#192.0.2.1 $HOST#" /etc/edge-dns.hosts
kill -HUP "$(pidof dnsmasq)"
nslookup "$HOST" 127.0.0.1          # 应返回 192.0.2.1
time /usr/libexec/edge-dns.sh        # 第 1 轮：池里还有别的地址，应切回可用 IP
nslookup "$HOST" 127.0.0.1          # 应恢复
```

要验证全池不可达时的表现，把 `state` 和 `pool` 里的地址全换成 `192.0.2.x` 再连跑两次：

```sh
cat /tmp/edge-dns.status             # 第 1 次：st=failing，n=1；state 仍有旧地址
cat /tmp/edge-dns.status             # 第 2 次：st=failing，n=2；hosts 仍保留旧钉住地址
```

Rust 版当前不会自动把 `st` 变为 `unpinned`（除非池为空）；恢复可用地址后会自动回到 `pinned`。

## 11. 回滚

```sh
uci del_list dhcp.@dnsmasq[0].addnhosts='/etc/edge-dns.hosts'
uci commit dhcp
sed -i '/edge-dns\.sh/d' /etc/crontabs/root
/etc/init.d/cron restart
rm -f /etc/edge-dns.hosts /etc/edge-dns.state /etc/edge-dns.pool /usr/libexec/edge-dns.sh
kill -HUP "$(pidof dnsmasq)"
```

改动前先 `sysupgrade -b /root/backup-$(date +%Y%m%d).tar.gz`，并把备份取回本机；恢复用 `sysupgrade -r`。

## 12. 适用清单（实测结论，脱敏）

| 目标类型 | 封锁层级 | 换 IP 有效 | 备注 |
|---|---|---|---|
| CDN 主站（多边缘、部分 IP 黑洞） | IP 级 | ✅ | 典型场景；不同解析器给出的边缘不同 |
| 站点 API/前端（TLS 被 RST） | SNI 级 | ❌ | 只能代理 |
| 静态资源 CDN | 通常正常 | — | 无需处理 |
| 被 DNS 污染的域名 | 污染 + 可能 SNI | ⚠️ | 需先拿到真实 IP；仍可能被 SNI 吃掉（§1.3 实测案例） |
| CDN 后缀放行、主域被拦 | SNI 级 | ❌ | 同一 IP 换 SNI 即见分晓，钉住是负功 |

> 判断依据始终是 §1 的控制变量实验，不要凭"时通时不通"猜。
> 结论有时效：名单更新、CDN 换边缘都会改判，做过就记日期。
