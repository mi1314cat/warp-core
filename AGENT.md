# warp-core AGENT
独立 WARP 项目（GitHub mi1314cat/warp-core，公开），其他项目只调用 CLI/接口，不改其他项目脚本。版本 0.3.2。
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
