# 目录树

> **Rust 版说明**：本仓库是 `gh-campus-network` 的 Rust 版。全部功能用 Rust（std-only）重写为单二进制 `campusnet`，源码位于 `src/`，通过 `Cargo.toml` 与 `scripts/build-router.sh` 构建；路由器上的 `/usr/libexec/*.sh`、`/etc/init.d/*`、`/etc/*.dsh` 均由 `campusnet install` 生成（下称兼容包装），仓库里没有对应的 `.sh` 源文件。

[返回项目首页](README.md) · [历史变更记录](CHANGELOG.md)

```
campus-network-rust/
├── README.md                      # 项目概览、整体架构、构建与断网排查
├── CHANGELOG.md                   # 历史变更记录
├── AGENTS.md                      # AGENT 贡献纪律（文档脱敏 / 语言 / 提交规范 / Rust 构建纪律）
├── TREE.md                        # 目录树（本文）
├── SKILL.md                       # 可执行手册（部署命令 / 验证 / 回滚 / 纪律）
├── LICENSE / LICENSE.zh-CN.md     # PolyForm Noncommercial 1.0.0（禁止商用）
├── NOTICE                         # 作者保留商业权利 + 权利不继承
├── Cargo.toml / Cargo.lock        # 包配置（Rust edition 2024，std-only，无第三方依赖）
├── .gitignore / .gitattributes    # 排除凭据与产物 / 强制 LF（兼容包装带 CRLF 到路由器跑不起来）
├── .github/
│   ├── CODEOWNERS                 # 隐私门禁相关文件（.github、tools/privacy-*、src/privacy.rs）的所有者
│   └── workflows/
│       ├── privacy.yml            # 旧版隐私检查（继续作为必需拦截项）
│       ├── privacy-observe.yml    # 新版自研隐私检查（共享 Rust 程序，只观察，不拦截，上传结果 artifact）
│       └── checks.yml             # Rust 检查（最新稳定版；build / test / clippy 阻塞，env 示例与 CLI 自检，fmt 仅提示）
├── src/                           # 全部 Rust 源码；campusnet <子命令> 入口在 main.rs
│   ├── main.rs                    # 入口与子命令分发（也按 argv[0] 兼容旧脚本名）
│   ├── bin/campusnet-privacy.rs   # 独立跨平台隐私检查程序入口（与 campusnet 共用 src/privacy.rs）
│   ├── util.rs                    # 公共函数：命令执行、UCI、IP/路由、心跳、真随机区间（拒绝采样）
│   ├── installer.rs               # install / install-monitor：装二进制、生成兼容包装与配置
│   ├── openwrt.rs                 # 兼容包装、init 脚本与 fw3 钩子（*.dsh）的内容
│   ├── langate.rs                 # LAN 外发阻断规则、短期许可与面板自检（lan-gate）
│   ├── netstate.rs                # 出口探测（wan-probe）与"有网/没网"五态判定（net-state）
│   ├── drcom.rs                   # 认证保活（campus-drcom，每轮重读配置，改密码无需重启）
│   ├── guard.rs                   # net-guardian guard：出口看门狗
│   ├── disguise.rs                # net-guardian gate：伪装闸门
│   ├── blackbox.rs                # net-guardian box：断网黑匣子
│   ├── watchdog.rs                # net-guardian check：进程看门狗
│   ├── diag.rs                    # diag-log：断网取证采样器（30±10s 一行，定位完就停）
│   ├── bootorder.rs               # boot-order：开机顺序唯一出处（幂等，UA3F 升级后重跑）
│   ├── edgedns.rs                 # edge-dns：DNS 钉住（评分 + 多 A）
│   ├── netscope.rs                # netscope：境外非白名单限速（观察/限速/关闭，iptables + ipset + hashlimit）
│   ├── monitor.rs                 # monitor-daemon / monitor-health / monitor-cgi / monitor-jump
│   ├── ca.rs                      # distrust-ca：按关键字撤销某个 CA（重建 bundle，自动备份）
│   ├── privacy.rs                 # privacy-audit / privacy-check：隐私自检、历史与二进制 blob 扫描、本地黑名单扫描
│   └── webui.rs                   # 把 assets/ 下的页面编进二进制（campusnet webui 输出）
├── assets/
│   ├── index.html                 # 状态面板首页（内嵌到二进制，install-monitor 写到 /www/monitor/）
│   ├── detail.html                # DNS 钉住详情页
│   └── local-toolbox.html         # 本地工具箱（生成 WiFi 密码 / 查真实 UA，浏览器直接开）
├── scripts/
│   ├── build-router.sh            # 交叉编译到 aarch64 musl 静态二进制（bin/campusnet-aarch64_*）
│   ├── edge-dns.conf.example      # 候选 IP 配置样例（域名|探测URL|候选IP|测速URL；Rust 版要求显式 IPv4 候选）
│   ├── edge-dns.env.example       # 31 个 EDNS_* 环境变量样例（Rust 版不自动加载，需写在 crontab 行或进程环境）
│   └── netscope.env.example       # netscope 配置样例（白名单、放行网段、限速参数）
├── reference/
│   ├── portal-protocol.md         # 门户协议与抓包证据
│   ├── net-state.md               # "有网/没网"的口径：五态理由、判据顺序、调用方式
│   ├── probe-cadence.md           # 探测节拍实测：各模块的真实间隔 + 小米设备的行为
│   ├── logging.md                 # 日志通道、级别、tag/事件、限频、轮转与隐私口径
│   ├── interfaces.md              # edge-dns.status 契约、CLI 退出码、安装摘要、布尔语义、路径环境变量
│   ├── edge-dns.md                # DNS 钉住：判定方法、Rust 版评分/池规则、客户端侧坑、故障注入与回滚
│   └── netscope.md                # 境外非白名单限速：策略、规则、文件清单、运维与实测数据
└── tools/
    ├── privacy-patterns.txt       # 隐私检查的匹配规则
    └── privacy-allowlist.txt      # 允许的保留地址、基础设施地址与 Rust 单元测试夹具清单
```

安装后路由器上的位置（由 `campusnet install` / `campusnet install-monitor` 生成，均为兼容包装）：

- `/usr/bin/campusnet`：唯一的二进制。
- `/usr/libexec/*.sh`、`/usr/sbin/monitor-daemon`、`/www/cgi-bin/monitor*`：`exec /usr/bin/campusnet <子命令>` 的薄包装。
- `/etc/init.d/{campus-drcom,guardian-guard,guardian-gate,guardian-box,guardian-check,diag-log,monitor,apbridge,wifi24off}`：procd 服务脚本。
- `/etc/{firewall.dsh,portal-block.dsh,guardian-gate.dsh}`：`fw3` include 脚本。