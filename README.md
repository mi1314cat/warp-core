# warp-core

独立 WARP 落地模块（0.3.2）。其他项目只调用 CLI，不改其他项目脚本。

红线：只生成内核内出站/endpoint 与路由/DNS 规则片段；不改系统默认路由、iptables、DNS；
不碰入站与 SSH。WARP 只影响标记节点的出站，入站（含 v4/v6）不受影响。

## 一键
一条命令复制粘贴直接装（install.sh 从 GitHub raw 拉取完整项目文件）：
```bash
curl -fsSL https://raw.githubusercontent.com/mi1314cat/warp-core/main/install.sh | bash
```
或下载解压/克隆完整项目后在项目目录运行 `bash install.sh`，效果相同。
```bash
# 默认装 /root/catmi/warp-core 并链接 /usr/local/bin/warp-core
warp-core register    # 网络抖动自动重试一次
warp-core doctor      # SSH 端口/sing-box 缺失只 WARN 不判失败
warp-core health --json   # 需要 sing-box 二进制(或 WARP_CORE_SINGBOX_BIN)与 curl
warp-core menu        # 真交互菜单: 状态/注册/健康/doctor/生成片段(片段写 600 文件不回显私钥)
bash /root/catmi/warp-core/uninstall.sh          # 卸载保留凭据
bash /root/catmi/warp-core/uninstall.sh --purge  # 全删含凭据
```
依赖：python3 必需；curl、sing-box 仅 health/watchdog 需要，安装时缺失会警告。
自定义目录 `WARP_CORE_HOME=/path bash install.sh` 后，每次调用前需
`export WARP_CORE_HOME=/path`，否则会去默认目录找凭据（安装输出会提醒）。
命令链接已存在且指向别处时不覆盖，改用完整路径调用。

## 契约
- `warp-core capabilities --json`（--json 放子命令前或后都可以）
- `register [--force]` / `import --account-file F --private-key-file F` / `license --license-file F`
- `status|health|egress-ip|doctor --json`
- `gen outbound --kernel sing-box|xray|mihomo|hy2 [--tag T] [--ip-preference dual|ipv4|ipv6] [--out F]`
- `gen route --kernel K --inbound-tag TAG --egress warp|landing|direct [--fail-mode open|closed] [--landing-failover|--no-landing-failover] [--tag T] [--landing-tag T] [--domains a.com,b.com] [--domains-file F] [--landing-first] [--domain-format suffix|rule-set]`
- `watchdog --api http://127.0.0.1:PORT --probe-socks H:P [--selector warp-fallback] [--interval 5] [--fail-threshold 2] [--recover-threshold 2] [--state-file F] [--log-file F] [--once]`（sing-box/HY2 feeder 的 fail-open 切换器）
- `gen dns --kernel K --inbound-tag TAG [--tag T] [--ip-preference ...]`（标记节点代解析走 WARP，防 DNS 泄漏）
- 信封：`{ok, version, data:{fragment, notes, requires}, message}`。
  fragment 内只有内核配置字段；notes 是说明，requires 是合并前置条件
  （如 xray fail-open 必须合并 routing.balancers+observatory，只抄 rules 不够）。
  错误也走同一信封（--json 时），退出码：0 成功 / 1 运行失败 / 2 参数或凭据问题 / 3 未注册。
- 规则顺序：落地 > WARP > 直连。凭据 `$WARP_CORE_HOME/state/credentials.json` 600，私钥不回显。

## 双栈策略（默认只走 WARP IPv4）
默认 `--ip-preference ipv4`（启用 WARP 时出站只有 WARP 的 IP，
不暴露服务器 IPv6）。严格单族：sing-box/xray 只含 v4 隧道地址且 allowed 只含
0.0.0.0/0；mihomo `ip-version: ipv4` 且不写 ipv6 地址；hy2 由 feeder 决定。
路由片段带 IPv6 护栏：标记入站与域名命中的 IPv6 目标 reject/blackhole，
fail-open 回退状态同样只回服务器原 IPv4、不得走原 IPv6。未标记普通流量不受影响。
`dual`/`ipv6` 保留可配置但非默认。

## fail 模式（默认 open）
- `open`（默认）：WARP 坏了自动回服务器原 IPv4，恢复自动切回 WARP。
  xray balancer / mihomo fallback 原生健康优先组；sing-box selector +
  `warp-core watchdog`（经 probe 入站真查 trace warp=on+IPv4，连续失败/恢复
  防抖后经 Clash API 切换，状态文件+日志可查）；hy2 在 feeder sing-box 同法。
  不用 urltest 选最快冒充优先级回退。
- `closed`：WARP 挂了标记/域名流量不通，绝不走直连。四内核都支持。
- 落地故障自动切 WARP：`--landing-failover` 默认开（xray balancer /
  mihomo fallback 链式组）；sing-box/hy2 无可靠优先级机制，明确报错，
  `--no-landing-failover` 可关。

## 域名分流
一份统一名单转四内核格式，优先级 **落地链 > 域名 WARP > 节点标记 > 直连**，
域名规则跟随 --fail-mode（默认 open 回原 IPv4）：
```bash
warp-core gen route --kernel xray --inbound-tag node01 --egress direct \
  --domains cloudflare.com,example.com --json
```
- xray：`domain:example.com` 规则；入站需 sniffing（destOverride http/tls/quic）或客户端发域名。
- sing-box：`domain_suffix` 规则，或 `--domain-format rule-set` 生成 inline rule-set；
  route 前需 `{action: sniff}` 或客户端发域名。
- mihomo：`DOMAIN-SUFFIX,example.com,warp-fallback`（closed 时 warp）；目的地为 IP 时需 sniffer。
- hy2：ACL `warp(suffix:example.com)`；feeder 须保留 DOMAIN 地址类型。
- `--landing-first`：同入站落地规则排最前（遮蔽域名/标记），仅节点有落地链时用。
- 同域名改目标要替换旧规则不要追加（先匹配先赢，追加的永远匹配不到）。
- **一个 WARP 账号不要多实例共用**：同私钥多处握手会互相抢会话（CF roaming），
  表现为随机黑洞超时（RN 实测）。每内核/每节点用独立 `WARP_CORE_HOME` 注册独立账号。

## DNS
- 客户端自带 DNS 流量（udp/53）按入站路由规则走 WARP。
- 内核代解析域名：`gen dns` 让标记入站的解析经 WARP（sing-box DoH detour、
  xray dns tag 路由、mihomo nameserver `#warp` 全局生效需注意、hy2 靠 feeder）。

## 安装顺序与降级契约（内核接入规范）

推荐顺序：**先装内核 → 再装 warp-core → 启用标记**；或只装内核，
用户启用 WARP 标记/域名时由接入层自动装 warp-core。两种顺序都支持，
warp-core 是可选增强，不是内核建节点的前置依赖。

1. **没装 warp-core**：内核建节点完全正常、走原出口；WARP 标记/域名
   选项不可用并明确提示未安装，不假成功、不阻断建节点。
2. **启用时自动装**：用户启用 WARP 标记/域名时，接入层先检测
   warp-core，缺失则自动一键安装（仿 Share-Service ensure 模式；
   提供可关的自动安装开关，关时只提示不装），装好并注册后生成
   片段、合并、重载内核。
3. **顺序无关**：先装内核后装 warp-core，已有节点不受影响、不需
   重建，启用标记时补出站+规则重载即可；先装 warp-core 后装
   内核，内核接入时检测到直接可用。
4. **卸载保护**：卸载 warp-core 时若有节点引用其出站/规则，须先
   清理引用回直连，或明确阻止卸载并提示，不留悬空配置。
5. **升级保留凭据**：重装/升级只换程序，不覆盖
   `$WARP_CORE_HOME/state/` 凭据（install.sh 已实测保留）。

检测契约（接入层 ensure 用，现命令已支撑）：
```bash
command -v warp-core >/dev/null && warp-core capabilities --json  # ok=true 且 version 可读 = 已安装
warp-core status --json   # data.registered=true = 已注册可生成片段
```
检测不到命令或 capabilities 失败即视为未安装，走第 1/2 条降级；
已安装未注册时先 `warp-core register` 再生成片段。
