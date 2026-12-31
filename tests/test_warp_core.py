import base64, importlib.util, json, os, pathlib, subprocess, sys, tempfile, unittest
from unittest import mock
src = pathlib.Path(__file__).parent.parent / "bin" / "warp-core"
mod = importlib.util.module_from_spec(importlib.util.spec_from_loader("wc", loader=None))
exec(compile(src.read_text(), str(src), "exec"), mod.__dict__)
PRIV = base64.b64encode(b"\x01" * 32).decode()
PEER = base64.b64encode(b"\x02" * 32).decode()
C = {"private_key": PRIV, "address_v4": "172.16.0.2", "address_v6": "2606:4700::2",
     "reserved": [1, 2, 3], "peer_public_key": PEER,
     "endpoint": "engage.cloudflareclient.com:2408"}
BIN = [sys.executable, str(src)]

def run_cli(args, home, stdin=""):
    env = dict(os.environ, WARP_CORE_HOME=str(home))
    return subprocess.run(BIN + args, input=stdin, capture_output=True,
                          text=True, env=env, timeout=20)

class T(unittest.TestCase):
    def test_sb_reserved(self):
        f, _, _ = mod.outbound_fragment("sing-box", C)
        self.assertEqual(f["endpoints"][0]["peers"][0]["reserved"], [1, 2, 3])
    def test_mihomo_reserved_ipv6(self):
        f, _, _ = mod.outbound_fragment("mihomo", C)  # 默认 ipv4 严格单族
        self.assertIn("reserved: [1, 2, 3]", f); self.assertNotIn("ipv6:", f)
        self.assertIn("ip-version: ipv4", f)
        f, _, _ = mod.outbound_fragment("mihomo", C, ip_preference="dual")
        self.assertIn("ipv6:", f); self.assertIn("ip-version: dual", f)
    def test_route_order_note(self):
        f, notes, _ = mod.route_fragment("sing-box", "node01", "warp", "closed")
        self.assertEqual(f["route"]["rules"][-1]["outbound"], "warp")
        self.assertNotIn("final", f["route"])  # 兜底由消费者决定
        f2, _, _ = mod.route_fragment("mihomo", "node01", "landing", "closed")
        self.assertIn("IN-NAME,node01,landing", f2)
    def test_fail_open_mihomo_group(self):
        f, _, req = mod.route_fragment("mihomo", "n", "warp", "open")
        self.assertIn("type: fallback", f)
        self.assertIn("proxies: [warp, DIRECT]", f)
        self.assertTrue(any("proxy-groups" in r for r in req))
    def test_fail_open_xray_balancer(self):
        f, _, req = mod.route_fragment("xray", "n", "warp", "open")
        rule = f["routing"]["rules"][-1]
        self.assertEqual(rule["balancerTag"], "warp-fallback")
        self.assertNotIn("outboundTag", rule)
        bal = f["routing"]["balancers"][0]
        self.assertEqual(bal["selector"], ["warp"])  # 只含 warp, 健康必走 warp
        self.assertEqual(bal["fallbackTag"], "wc-direct-v4")  # 只回原 IPv4, 且不以 warp 为前缀
        self.assertEqual(f["observatory"]["subjectSelector"], ["warp"])
    def test_fail_open_all_kernels_supported(self):
        # fail-open 默认开: sb selector+watchdog, hy2 feeder selector
        f, _, req = mod.route_fragment("sing-box", "n", "warp")  # 默认 open
        sel = f["outbounds"][0]
        self.assertEqual(sel["type"], "selector")
        self.assertEqual(sel["outbounds"], ["warp", "warp-direct-v4"])
        self.assertEqual(sel["default"], "warp")
        self.assertEqual(f["outbounds"][1]["domain_resolver"]["strategy"], "ipv4_only")
        self.assertTrue(any("watchdog" in r for r in req))
        f, notes, req = mod.route_fragment("hy2", "n", "warp")
        self.assertEqual(f["acl"]["inline"], ["warp(all)"])
        self.assertTrue(any("watchdog" in r for r in req))
    def test_landing_failover_unsupported_kernels_error(self):
        for k in ("sing-box", "hy2"):
            with self.assertRaises(mod.CredError):
                mod.route_fragment(k, "n", "warp", landing_first=True)
            f, _, _ = mod.route_fragment(k, "n", "warp", landing_first=True,
                                         landing_failover=False)
            self.assertTrue(f)
    def test_caps(self):
        self.assertIn("gen.route", mod.CAPS)
        self.assertIn("gen.dns", mod.CAPS)
        self.assertIn("ip-preference.ipv4", mod.CAPS)
    def test_xray_route_tag_matches_outbound(self):
        f, _, _ = mod.route_fragment("xray", "n1", "warp", "closed")
        self.assertEqual(f["routing"]["rules"][-1]["outboundTag"], "warp")
        ob, _, _ = mod.outbound_fragment("xray", C)
        self.assertEqual(ob["tag"], "warp")
    def test_custom_tag_plumbing(self):
        ob, _, _ = mod.outbound_fragment("hy2", C, tag="warp2")
        self.assertEqual(ob["outbounds"][0]["name"], "warp2")
        for k in ("sing-box", "xray", "mihomo", "hy2"):
            f, _, _ = mod.route_fragment(k, "n1", "warp", "closed", warp_tag="warp2")
            self.assertIn("warp2", json.dumps(f) if not isinstance(f, str) else f)
            self.assertNotIn('"warp"', json.dumps(f) if not isinstance(f, str) else "")
        f, _, _ = mod.route_fragment("xray", "n1", "warp", "open", warp_tag="warp2")
        self.assertEqual(f["routing"]["balancers"][0]["selector"], ["warp2"])
        self.assertEqual(f["routing"]["rules"][-1]["balancerTag"], "warp2-fallback")
    def test_hy2_outbounds_list(self):
        f, notes, req = mod.outbound_fragment("hy2", C)
        self.assertEqual(f["outbounds"][0]["name"], "warp")
        self.assertEqual(f["outbounds"][0]["type"], "socks5")
        self.assertNotIn("note", f)  # fragment 纯净, 说明在 notes
        r, _, _ = mod.route_fragment("hy2", "n1", "warp", "closed")
        self.assertEqual(r["acl"]["inline"], ["warp(all)"])
        self.assertNotIn("_note", r)
    def test_fragment_purity(self):
        for k in mod.KERNELS:
            for frag in (mod.outbound_fragment(k, C)[0],
                         mod.route_fragment(k, "n", "warp", "closed")[0]):
                if isinstance(frag, dict):
                    self.assertFalse([x for x in frag if x.startswith("_")], (k, frag))
    def test_ip_preference(self):
        f, _, _ = mod.outbound_fragment("xray", C, ip_preference="ipv4")
        self.assertEqual(f["settings"]["address"], ["172.16.0.2/32"])
        f, _, _ = mod.outbound_fragment("sing-box", C, ip_preference="ipv6")
        self.assertEqual(f["endpoints"][0]["address"], ["2606:4700::2/128"])
        f, _, _ = mod.outbound_fragment("mihomo", C, ip_preference="ipv4")
        self.assertIn("ip-version: ipv4", f)
        self.assertNotIn("ipv6:", f)  # 严格单族, 不写 v6 地址
        with self.assertRaises(mod.CredError):
            mod.outbound_fragment("xray", dict(C, address_v6=""), ip_preference="ipv6")
    def test_validate_creds_rejects_broken(self):
        with self.assertRaises(mod.CredError):
            mod.outbound_fragment("mihomo", dict(C, address_v4="", address_v6=""))
        with self.assertRaises(mod.CredError):
            mod.outbound_fragment("sing-box", dict(C, reserved=[1, 2]))
        with self.assertRaises(mod.CredError):
            mod.outbound_fragment("xray", dict(C, private_key="not-base64!!"))
    def test_domain_route_formats_and_order(self):
        doms = ["cloudflare.com", "Example.COM"]
        f, _, _ = mod.route_fragment("xray", "n", "direct", "closed", domains=doms)
        rules = f["routing"]["rules"]
        self.assertEqual(rules[0]["inboundTag"], ["warp-dns"])  # DNS 规则置首
        self.assertEqual(rules[1]["outboundTag"], "wc-block-v6")  # IPv6 护栏
        self.assertEqual(rules[2]["domain"],
                         ["domain:cloudflare.com", "domain:example.com"])
        self.assertEqual(rules[2]["outboundTag"], "warp")
        self.assertEqual(rules[3]["outboundTag"], "direct")  # 节点标记在后
        f, _, _ = mod.route_fragment("sing-box", "n", "direct", "closed", domains=doms)
        self.assertEqual(f["route"]["rules"][0]["action"], "reject")  # IPv6 护栏
        self.assertEqual(f["route"]["rules"][1]["domain_suffix"],
                         ["cloudflare.com", "example.com"])
        f, _, _ = mod.route_fragment("sing-box", "n", "direct", "closed",
                                     domains=doms, domain_format="rule-set")
        self.assertEqual(f["route"]["rule_set"][0]["type"], "inline")
        self.assertEqual(f["route"]["rules"][1]["rule_set"], ["warp-domains"])
        f, _, _ = mod.route_fragment("mihomo", "n", "direct", "closed", domains=doms)
        self.assertIn("DOMAIN-SUFFIX,cloudflare.com,warp", f)
        self.assertLess(f.index("DOMAIN-SUFFIX"), f.index("IN-NAME"))
        f, _, _ = mod.route_fragment("hy2", "n", "direct", "closed", domains=doms)
        self.assertEqual(f["acl"]["inline"],
                         ["warp(suffix:cloudflare.com)",
                          "warp(suffix:example.com)", "direct(all)"])
    def test_domain_landing_first_priority(self):
        for k in mod.KERNELS:
            f, notes, _ = mod.route_fragment(k, "n", "warp",
                                             domains=["cloudflare.com"],
                                             landing_first=True,
                                             landing_failover=False)
            text = f if isinstance(f, str) else json.dumps(f)
            self.assertLess(text.index("landing"), text.index("cloudflare"), k)
    def test_domain_normalize_and_reject(self):
        self.assertEqual(mod.normalize_domains(
            ["https://*.Example.com:443/x", "example.com", "# comment"]),
            ["example.com"])
        for bad in (["1.2.3.4"], ["nodot"], ["-bad.com"]):
            with self.assertRaises(mod.CredError):
                mod.normalize_domains(bad)
        f, _, _ = mod.route_fragment("sing-box", "n", "direct", fail_mode="open",
                                     domains=["cloudflare.com"])
        self.assertEqual(f["route"]["rules"][1]["outbound"], "warp-fallback")
        f, _, _ = mod.route_fragment("mihomo", "n", "direct", fail_mode="open",
                                     domains=["cloudflare.com"])
        self.assertIn("DOMAIN-SUFFIX,cloudflare.com,warp-fallback", f)
    def test_dns_fragments(self):
        f, _, _ = mod.dns_fragment("sing-box", "node01")
        self.assertEqual(f["dns"]["servers"][0]["detour"], "warp")
        # WG peer 域名必须直连解析, 否则经 warp 解析死锁 (RN 实测)
        self.assertEqual(f["dns"]["rules"][0]["domain"],
                         ["engage.cloudflareclient.com"])
        self.assertEqual(f["dns"]["rules"][0]["server"], "local")
        self.assertEqual(f["dns"]["rules"][1]["inbound"], ["node01"])
        # sing-box 1.14: 有 dns 无 default_domain_resolver 拒绝启动 (RN 实测)
        self.assertEqual(f["route"]["default_domain_resolver"], "local")
        self.assertEqual(f["dns"]["strategy"], "ipv4_only")  # 默认只回 A
        f, _, _ = mod.dns_fragment("xray", "node01", ip_preference="ipv4")
        self.assertEqual(f["dns"]["queryStrategy"], "UseIPv4")
        self.assertEqual(f["dns"]["servers"][0]["domains"],
                         ["engage.cloudflareclient.com"])
        self.assertEqual(f["routing"]["rules"][0]["outboundTag"], "warp")
        f, notes, _ = mod.dns_fragment("mihomo", "node01")
        self.assertIn("ipv6: false", f)
        self.assertIn("enhanced-mode: fake-ip", f)
        self.assertIn("proxy-server-nameserver", f)
        self.assertTrue(any("fake-ip" in n for n in notes))
        with self.assertRaises(mod.CredError):
            mod.dns_fragment("hy2", "node01")
    def test_parse_ssh_ports(self):
        ss = ("LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*\n"
              "LISTEN 0 128 0.0.0.0:2222 0.0.0.0:*\n")
        self.assertEqual(mod.parse_ssh_ports(ss), {22, 2222})
        # 旧计数法会把 22 双栈+2222 数成 3 假 PASS, 新法要求三端口齐全
        self.assertFalse({22, 2222, 22222} <= mod.parse_ssh_ports(ss))
    def test_x25519_pure_python_rfc7748(self):
        scalar = bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        expect_pub = bytes.fromhex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        with mock.patch.object(mod.subprocess, "run", side_effect=OSError), \
             mock.patch.object(mod.os, "urandom", return_value=scalar):
            priv, pub = mod.gen_keypair()
        self.assertEqual(base64.b64decode(pub), expect_pub)
    def test_save_creds_perm_600(self):
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.dict(os.environ, WARP_CORE_HOME=d):
                mod.save_creds(C)
                p = pathlib.Path(d) / "state" / "credentials.json"
                self.assertEqual(oct(p.stat().st_mode)[-3:], "600")
                self.assertEqual(oct(p.parent.stat().st_mode)[-3:], "700")

    def test_default_ipv4_strict_all_kernels(self):
        f, _, _ = mod.outbound_fragment("sing-box", C)
        self.assertEqual(f["endpoints"][0]["address"], ["172.16.0.2/32"])
        self.assertEqual(f["endpoints"][0]["peers"][0]["allowed_ips"], ["0.0.0.0/0"])
        f, _, _ = mod.outbound_fragment("xray", C)
        self.assertEqual(f["settings"]["peers"][0]["allowedIPs"], ["0.0.0.0/0"])
    def test_ipv6_guards_scoped(self):
        # 标记入站 v6 目标 reject/blackhole; 未标记普通流量无护栏
        f, _, _ = mod.route_fragment("sing-box", "n", "warp", "closed")
        self.assertIn({"inbound": ["n"], "ip_version": 6, "action": "reject"},
                      f["route"]["rules"])
        f, _, _ = mod.route_fragment("sing-box", "n", "direct", "closed")
        self.assertFalse(any(r.get("action") == "reject"
                             for r in f["route"]["rules"]))
        f, _, _ = mod.route_fragment("xray", "n", "warp", "closed")
        self.assertTrue(any(r.get("ip") == ["::/0"] for r in f["routing"]["rules"]))
        self.assertIn("wc-block-v6", [o["tag"] for o in f["outbounds"]])
        f, _, _ = mod.route_fragment("mihomo", "n", "warp", "closed")
        self.assertIn("AND,((IN-NAME,n),(IP-CIDR6,::/0,no-resolve)),REJECT", f)
        f, _, req = mod.route_fragment("hy2", "n", "warp", "closed")
        self.assertTrue(any("ip_version=6 reject" in r for r in req))
        # dual 时不加护栏
        f, _, _ = mod.route_fragment("sing-box", "n", "warp", "closed",
                                     ip_preference="dual")
        self.assertFalse(any(r.get("action") == "reject"
                             for r in f["route"]["rules"]))
    def test_xray_ipv4_route_includes_dns_useipv4(self):
        f, _, req = mod.route_fragment("xray", "n", "warp", "closed")
        self.assertEqual(f["dns"]["queryStrategy"], "UseIPv4")
        self.assertEqual(f["routing"]["rules"][0]["inboundTag"], ["warp-dns"])
    def test_landing_failover_xray_mihomo(self):
        f, _, _ = mod.route_fragment("xray", "n", "warp", landing_first=True)
        bals = {b["tag"]: b for b in f["routing"]["balancers"]}
        self.assertEqual(bals["landing-fallback"]["selector"], ["landing"])
        self.assertEqual(bals["landing-fallback"]["fallbackTag"], "warp")
        self.assertEqual(bals["warp-fallback"]["fallbackTag"], "wc-direct-v4")
        self.assertEqual(f["routing"]["rules"][2]["balancerTag"], "landing-fallback")
        f, _, _ = mod.route_fragment("mihomo", "n", "warp", landing_first=True)
        self.assertIn("proxies: [landing, warp-fallback]", f)
        self.assertIn("proxies: [warp, DIRECT]", f)
        self.assertIn("IN-NAME,n,landing-fallback", f)
        f, _, _ = mod.route_fragment("mihomo", "n", "warp", landing_first=True,
                                     landing_failover=False)
        self.assertNotIn("landing-fallback", f)
    def test_watchdog_switch_logic(self):
        import argparse as ap
        calls = []
        state = {"now": "warp"}
        def fake_api(api, method, path, body=None):
            calls.append((method, path, body))
            if method == "PUT":
                state["now"] = body["name"]
            return dict(state)
        args = ap.Namespace(json=True, api="http://127.0.0.1:9090",
                            selector="warp-fallback", warp_value="warp",
                            direct_value="warp-direct-v4",
                            probe_socks="127.0.0.1:40002",
                            probe_url="https://www.cloudflare.com/cdn-cgi/trace",
                            interval=1, fail_threshold=2, recover_threshold=2,
                            state_file=None, log_file=None, once=False,
                            max_cycles=2)
        with mock.patch.object(mod, "_probe_warp",
                               return_value=(False, "", "warp=off")), \
             mock.patch.object(mod, "_api", side_effect=fake_api), \
             mock.patch.object(mod.time, "sleep", lambda x: None):
            rc = mod.cmd_watchdog(args)
        self.assertEqual(rc, 0)
        self.assertEqual(state["now"], "warp-direct-v4")  # 连续2次失败才切
        puts = [c for c in calls if c[0] == "PUT"]
        self.assertEqual(len(puts), 1)
    # ---- CLI 契约 (子进程) ----
    def _home_with_creds(self, d):
        home = pathlib.Path(d)
        (home / "state").mkdir(parents=True)
        p = home / "state" / "credentials.json"
        p.write_text(json.dumps(C)); os.chmod(p, 0o600)
        return home
    def test_cli_json_before_subcommand(self):
        with tempfile.TemporaryDirectory() as d:
            home = self._home_with_creds(d)
            for args in (["--json", "status"], ["status", "--json"]):
                r = run_cli(args, home)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertTrue(json.loads(r.stdout)["ok"])
    def test_cli_corrupt_creds_json_error(self):
        with tempfile.TemporaryDirectory() as d:
            home = self._home_with_creds(d)
            (home / "state" / "credentials.json").write_text("not json")
            r = run_cli(["status", "--json"], home)
            self.assertEqual(r.returncode, 2)
            self.assertFalse(json.loads(r.stdout)["ok"])
            self.assertNotIn("Traceback", r.stderr)
    def test_cli_health_missing_bin_json_error(self):
        with tempfile.TemporaryDirectory() as d:
            home = self._home_with_creds(d)
            env = dict(os.environ, WARP_CORE_HOME=str(home),
                       WARP_CORE_SINGBOX_BIN="/nonexistent/sb")
            r = subprocess.run(BIN + ["health", "--json"], capture_output=True,
                               text=True, env=env, timeout=20)
            self.assertEqual(r.returncode, 2)
            self.assertFalse(json.loads(r.stdout)["ok"])
    def test_cli_gen_defaults_open_ipv4(self):
        with tempfile.TemporaryDirectory() as d:
            home = self._home_with_creds(d)
            r = run_cli(["gen", "route", "--kernel", "sing-box", "--json"], home)
            self.assertEqual(r.returncode, 0, r.stderr)
            frag = json.loads(r.stdout)["data"]["fragment"]
            self.assertEqual(frag["outbounds"][0]["type"], "selector")
            r = run_cli(["gen", "route", "--kernel", "sing-box",
                         "--landing-first", "--json"], home)
            self.assertEqual(r.returncode, 2)  # 落地 failover 无机制明确报错
            self.assertFalse(json.loads(r.stdout)["ok"])
            r = run_cli(["gen", "outbound", "--kernel", "xray", "--json"], home)
            frag = json.loads(r.stdout)["data"]["fragment"]
            self.assertEqual(frag["settings"]["address"], ["172.16.0.2/32"])
    def test_cli_menu_interactive(self):
        with tempfile.TemporaryDirectory() as d:
            home = self._home_with_creds(d)
            r = run_cli(["menu"], home, stdin="1\n0\n")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("已注册", r.stdout)
            r = run_cli(["menu"], home, stdin="")  # EOF 干净退出
            self.assertEqual(r.returncode, 0, r.stderr)
    def test_cli_gen_out_perm_600(self):
        with tempfile.TemporaryDirectory() as d:
            home = self._home_with_creds(d)
            out = pathlib.Path(d) / "frag.json"
            r = run_cli(["gen", "outbound", "--kernel", "xray",
                         "--out", str(out), "--json"], home)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(oct(out.stat().st_mode)[-3:], "600")
            r = run_cli(["gen", "outbound", "--kernel", "xray",
                         "--out", "/nonexistent-dir/x.json", "--json"], home)
            self.assertEqual(r.returncode, 2)
            self.assertFalse(json.loads(r.stdout)["ok"])
    def test_cli_menu_gen_no_secret_echo(self):
        with tempfile.TemporaryDirectory() as d:
            home = self._home_with_creds(d)
            r = run_cli(["menu"], home, stdin="5\nxray\n0\n")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn(PRIV, r.stdout)  # 私钥不回显终端
            out = home / "runtime" / "menu-outbound-xray.json"
            self.assertTrue(out.is_file())
            self.assertEqual(oct(out.stat().st_mode)[-3:], "600")
    def test_register_retries_once_on_network_error(self):
        resp = {"id": "a", "token": "t", "account": {},
                "config": {"client_id": base64.b64encode(bytes([1, 2, 3])).decode(),
                           "interface": {"addresses": {"v4": "172.16.0.2/32",
                                                       "v6": "2606:4700::2/128"}},
                           "peers": [{"public_key": PEER}]}}
        args = argparse_ns = type("A", (), {"json": True, "force": False})()
        with mock.patch.object(mod, "load_creds", return_value=None), \
             mock.patch.object(mod, "gen_keypair", return_value=(PRIV, PEER)), \
             mock.patch.object(mod, "cf_request",
                               side_effect=[TimeoutError("timed out"), resp]) as cf, \
             mock.patch.object(mod, "save_creds") as save, \
             mock.patch.object(mod.time, "sleep", lambda x: None):
            import io, contextlib
            with contextlib.redirect_stdout(io.StringIO()):
                rc = mod.cmd_register(args)
        self.assertEqual(rc, 0); self.assertEqual(cf.call_count, 2)
        save.assert_called_once()
    def test_doctor_env_checks_warn_not_fail(self):
        with tempfile.TemporaryDirectory() as d:
            home = self._home_with_creds(d)
            args = type("A", (), {"json": True})()
            import io, contextlib
            buf = io.StringIO()
            with mock.patch.dict(os.environ, {"WARP_CORE_HOME": str(home)}), \
                 mock.patch.object(mod, "_run", side_effect=[
                     ("default via 1.1.1.1 dev eth0", ""), ("", "")]), \
                 mock.patch.object(mod.shutil, "which", return_value=None), \
                 contextlib.redirect_stdout(buf):
                rc = mod.cmd_doctor(args)
            self.assertEqual(rc, 0)  # SSH/sing-box 缺失只 WARN
            checks = {c["name"]: c for c in json.loads(buf.getvalue())["data"]["checks"]}
            self.assertEqual(checks["ssh_listeners"]["level"], "warn")
            self.assertFalse(checks["ssh_listeners"]["ok"])
            self.assertEqual(checks["sing_box_bin_for_health"]["level"], "warn")
    def test_install_uninstall_isolated(self):
        root = pathlib.Path(__file__).parent.parent
        with tempfile.TemporaryDirectory() as d:
            dest = pathlib.Path(d) / "home"; linkdir = pathlib.Path(d) / "linkbin"
            linkdir.mkdir()
            env = dict(os.environ, WARP_CORE_HOME=str(dest),
                       WARP_CORE_LINK_DIR=str(linkdir))
            r = subprocess.run(["bash", str(root / "install.sh")],
                               capture_output=True, text=True, env=env, timeout=20)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue((dest / "bin" / "warp-core").is_file())
            self.assertTrue((dest / ".warp-core-install").is_file())
            self.assertEqual(os.readlink(linkdir / "warp-core"),
                             str(dest / "bin" / "warp-core"))
            self.assertIn("export WARP_CORE_HOME", r.stdout)  # 自定义目录提示
            (dest / "state" / "credentials.json").write_text("{}")
            r = subprocess.run(["bash", str(dest / "uninstall.sh")],
                               capture_output=True, text=True, env=env, timeout=20)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse((dest / "bin").exists())
            self.assertTrue((dest / "state" / "credentials.json").is_file())
            self.assertFalse((linkdir / "warp-core").exists())
            r = subprocess.run(["bash", str(dest / "uninstall.sh"), "--purge"],
                               capture_output=True, text=True, env=env, timeout=20)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(dest.exists())
    def test_install_link_conflict_and_no_src(self):
        root = pathlib.Path(__file__).parent.parent
        with tempfile.TemporaryDirectory() as d:
            dest = pathlib.Path(d) / "home"; linkdir = pathlib.Path(d) / "linkbin"
            linkdir.mkdir(); (linkdir / "warp-core").write_text("other")
            env = dict(os.environ, WARP_CORE_HOME=str(dest),
                       WARP_CORE_LINK_DIR=str(linkdir))
            r = subprocess.run(["bash", str(root / "install.sh")],
                               capture_output=True, text=True, env=env, timeout=20)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual((linkdir / "warp-core").read_text(), "other")  # 不覆盖
            self.assertIn("未覆盖", r.stderr)
            # 远程拉取失败: 明确报错且不留半成品目录
            empty = pathlib.Path(d) / "empty"; empty.mkdir()
            (empty / "install.sh").write_text((root / "install.sh").read_text())
            dest2 = pathlib.Path(d) / "home2"
            env2 = dict(env, WARP_CORE_HOME=str(dest2),
                        WARP_CORE_RAW_BASE="file:///nonexistent-warp-core")
            r = subprocess.run(["bash", str(empty / "install.sh")],
                               capture_output=True, text=True, env=env2, timeout=20)
            self.assertEqual(r.returncode, 2)
            self.assertFalse(dest2.exists())
    def test_install_remote_pipe_simulated(self):
        # 模拟 curl | bash: install.sh 经 stdin 运行, 文件从 raw 基址拉取
        root = pathlib.Path(__file__).parent.parent
        with tempfile.TemporaryDirectory() as d:
            dest = pathlib.Path(d) / "home"; linkdir = pathlib.Path(d) / "linkbin"
            linkdir.mkdir()
            env = dict(os.environ, WARP_CORE_HOME=str(dest),
                       WARP_CORE_LINK_DIR=str(linkdir),
                       WARP_CORE_RAW_BASE=root.as_uri())
            script = (root / "install.sh").read_text()
            r = subprocess.run(["bash"], input=script, capture_output=True,
                               text=True, env=env, timeout=20,
                               cwd=str(pathlib.Path(d)))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue((dest / "bin" / "warp-core").is_file())
            self.assertTrue((dest / "uninstall.sh").is_file())
            self.assertEqual((dest / "VERSION").read_text().strip(),
                             (root / "VERSION").read_text().strip())
if __name__ == "__main__":
    unittest.main()
