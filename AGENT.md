# warp-core AGENT
独立 WARP 项目（GitHub mi1314cat/warp-core，公开），其他项目只调用 CLI/接口，不改其他项目脚本。版本 0.5.1(严格审核修复bump)。
一键：curl -fsSL https://raw.githubusercontent.com/mi1314cat/warp-core/main/install.sh | bash
红线：不改默认路由/iptables/DNS，不碰入站/SSH；凭据 600 不回显；禁止共享密钥；上传先脱敏，一轮只推一次，推后 raw 原文拉取复验。
规则顺序落地 > 域名 WARP > 节点标记 > 直连。Mihomo WG 字段 public-key（非 peer-public-key，实测）。
契约要点：fragment 纯净（说明进 data.notes、合并前置进 data.requires）；
fail-open 默认开四内核：xray balancer/mihomo fallback 原生组，sing-box selector+watchdog 真查 trace 切换，hy2 feeder 同法；closed 可配置。
落地 failover 默认开（xray/mihomo，sb/hy2 明确报错）。
--ip-preference 默认 ipv4 严格单族+IPv6 护栏 reject，不暴露服务器 IPv6；dual/ipv6 可配置。gen dns 防标记节点 DNS 泄漏。
一个 WARP 账号不要多实例共用（抢会话），每内核/每节点独立 WARP_CORE_HOME 注册。

## 安装顺序与降级契约（接入规范）
推荐：内核 → warp-core → 启用标记；或启用标记时接入层自动装。
1. 没装 warp-core：内核建节点正常走原出口，标记/域名选项不可用并明确提示，不假成功、不阻断。
2. 启用标记/域名时接入层先检测，缺失自动一键安装（ensure 模式，自动安装开关可关），装好注册后生成片段合并重载。
3. 先内核后 warp-core：已有节点不受影响不需重建，启用时补出站+规则重载；先 warp-core 后内核：接入检测到直接可用。
4. 卸载 warp-core 时有节点引用其出站/规则：先清理引用回直连，或阻止并提示，不留悬空配置。
5. 升级/重装不覆盖 state 凭据。
检测：command -v warp-core && warp-core capabilities --json（ok+version）；warp-core status --json 看 data.registered。

rotate 0.5.1: tier-0会话重启(feeder重启请求/ack,无feeder明说跳过)->standby池(免费3/Plus1,无常驻守护refill手动/cron,10-20min抖动)->重注册候选; Plus注册后立即绑license+GET回读+探活验warp=plus,免费license不重绑; 同IP默认不切换,池探尽提前停,冷却600/120/1800,429退避60-180-600-1800+Retry-After不封顶,所有CF API 429统一立停,日预算24,force不绕429/预算/锁; 旧账号延迟注销回滚窗口+备份1代; manifest+generation+ack契约+drain; socks make-before-break; MCP tools含dry_run/幂等/异步operation; 审计600不记凭据。注册指纹同步wgcf v0a5641常量+TLS1.2-only,JA3与uTLS仍不同明说。诚实口径:不保证新IP/地区/信誉,存量连接可能断。结果字段:成败以result/ip_changed为准,身份是否换看identity_rotated(=identity_changed),rotated仅兼容保留(执行了切换动作,不等于IP已变,可与result=unchanged并存)不要只看rotated;manifest等feeder翻转最终复测后一次性写,一次切换generation只增1。

0.5.1审核修复: register与rotate共用429/预算/冷却门+flock+备份+manifest+延迟注销队列(多条目,失败保留); 三档统一裁决(target/probe-url/avoid/prefer/plus); Plus回读失败以探活plus回写,license回读不到报未确认; 状态损坏报错不重置; ack期望集合--expect-ack(status=ok才过,partial不排注销不谎报回滚); final probe未过partial; pool探活失败不入池/复探回写/bind回写; flock全程不偷锁+fsync+幂等参数哈希; 参数硬上限/dry-run阻断项/status脱敏reserved。
