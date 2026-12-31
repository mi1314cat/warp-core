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

    # ---- rotate / socks (0.4.0) ----
    def _fake_creds(self, ip="172.16.0.2"):
        import base64 as b64
        k = b64.b64encode(b"\x01"*32).decode()
        return {"private_key": k, "peer_public_key": k,
                "endpoint": "engage.cloudflareclient.com:2408",
                "address_v4": ip, "address_v6": "2606:4700:110::2",
                "reserved": [1, 2, 3], "account_id": "old-id",
                "token": "old-token", "license": "", "account_type": "free"}
    def _rotate_args(self, **kw):
        import argparse
        d = dict(json=True, attempts=3, cooldown=None, attempt_gap=0,
                 probe_port=40098, probe_socks="", skip_old_probe=False,
                 keep_old=False, force=False, no_restart=True,
                 source="fresh_only")
        d.update(kw); return argparse.Namespace(**d)
    def _pr(self, ip, loc="US", colo="SJC", warp="on", ok=True, **kw):
        r = {"ok": ok, "ip": ip, "loc": loc, "colo": colo, "warp": warp,
             "error": "" if ok else "boom", "probe_ms": 100,
             "target_ok": None, "target_status": None}
        r.update(kw); return r
    def _run_rotate(self, args):
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = mod.cmd_rotate(args)
        return rc, json.loads(buf.getvalue())
    def test_socks_config_ipv4_only_fail_closed(self):
        cfg = mod.socks_config(self._fake_creds(), 40021)
        self.assertEqual(cfg["inbounds"][0]["listen"], "127.0.0.1")
        self.assertEqual(cfg["route"]["final"], "warp")
        self.assertIn({"ip_version": 6, "action": "reject"}, cfg["route"]["rules"])
        self.assertEqual(cfg["dns"]["strategy"], "ipv4_only")
        ep = cfg["endpoints"][0]
        self.assertEqual(ep["peers"][0]["allowed_ips"], ["0.0.0.0/0"])
        self.assertTrue(all(":" not in a for a in ep["address"]))
    def test_rotate_changes_ip_and_backups(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["WARP_CORE_HOME"] = d
            mod.save_creds(self._fake_creds())
            cand = self._fake_creds("172.16.0.9"); cand["account_id"] = "new-id"
            probes = iter([self._pr("104.28.1.1"), self._pr("104.28.2.2")])
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, port, **k: next(probes)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args())
            self.assertEqual(rc, 0); self.assertTrue(out["data"]["ip_changed"])
            self.assertTrue(out["data"]["identity_changed"])
            self.assertEqual(out["data"]["method"], "register")
            self.assertEqual(out["data"]["result"], "changed")
            self.assertEqual(out["data"]["colo"], "SJC")
            self.assertEqual(out["data"]["new_exit_ip"], "104.28.2.2")
            self.assertTrue(pathlib.Path(out["data"]["backup"]).is_file())
            self.assertEqual(mod.load_creds()["account_id"], "new-id")
            # 旧账号延迟注销: pending 文件在, 未立即 DELETE
            self.assertIn("延迟注销", out["data"]["old_account"])
            self.assertTrue((pathlib.Path(d)/"state"/"backups"/"pending-delete.json").is_file())
            self.assertEqual(out["data"]["manifest"]["generation"], 1)
    def test_rotate_same_ip_honest_and_cooldown(self):
        # 0.5.0: require_ip_change 默认开, 同 IP 不接受切换(旧行为已改)
        with tempfile.TemporaryDirectory() as d:
            os.environ["WARP_CORE_HOME"] = d
            mod.save_creds(self._fake_creds())
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.1.1")), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(attempts=2))
                self.assertEqual(rc, 1)
                self.assertFalse(out["data"]["ip_changed"])
                self.assertFalse(out["data"]["identity_changed"])
                self.assertEqual(mod.load_creds()["account_id"], "old-id")
                rc2, out2 = self._run_rotate(self._rotate_args())
                self.assertEqual(rc2, 2)  # 失败冷却 1800
                self.assertEqual(out2["data"]["error_code"], "COOLDOWN_ACTIVE")
    def test_rotate_all_unhealthy_rolls_back(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["WARP_CORE_HOME"] = d
            mod.save_creds(self._fake_creds())
            seq = iter([self._pr("104.28.1.1"),
                        self._pr("", ok=False), self._pr("", ok=False)])
            with mock.patch.object(mod, "register_new_account",
                                   return_value=self._fake_creds("172.16.0.9")), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, port, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(attempts=2))
            self.assertEqual(rc, 1); self.assertTrue(out["data"]["rolled_back"])
            self.assertEqual(mod.load_creds()["account_id"], "old-id")
    def test_caps_rotate_socks(self):
        self.assertIn("rotate", mod.CAPS); self.assertIn("socks-egress", mod.CAPS)
class T050(unittest.TestCase):
    _fake_creds = T._fake_creds
    _rotate_args = T._rotate_args
    _pr = T._pr
    _run_rotate = T._run_rotate
    _home_with_creds = T._home_with_creds
    """0.5.0 rotate 优化单测(mock 网络, 不真注册)。"""
    def _home(self, d, creds=None):
        os.environ["WARP_CORE_HOME"] = d
        mod.save_creds(creds or self._fake_creds())
    # 指纹
    def test_fingerprint_constants(self):
        self.assertEqual(mod.VERSION, "0.5.1")
        self.assertIn("v0a5641", mod.cf_api())
        self.assertEqual(mod.CF_VER, "a-6.38.9-5641")
        self.assertEqual(mod.CF_UA, "1.1.1.1/6.38.9-5641 (Android 16.0.0)")
        ctx = mod._cf_tls_context()
        import ssl as _ssl
        self.assertEqual(ctx.minimum_version, _ssl.TLSVersion.TLSv1_2)
        self.assertEqual(ctx.maximum_version, _ssl.TLSVersion.TLSv1_2)
        # 裸 SSLContext 不加载系统 CA, 注册必 CERTIFICATE_VERIFY_FAILED
        self.assertEqual(ctx.verify_mode, _ssl.CERT_REQUIRED)
        self.assertGreater(ctx.cert_store_stats().get("x509_ca", 0), 0)
    def test_register_body_and_no_retry_429(self):
        seen = {}
        def fake_cf(method, url, body=None, token=None):
            seen.update(body); seen["url"] = url
            raise mod.CredError("HTTP 429", status=429, retry_after=120)
        with mock.patch.object(mod, "cf_request", side_effect=fake_cf) as cf, \
             mock.patch.object(mod, "gen_keypair", return_value=(PRIV, PEER)):
            with self.assertRaises(mod.CredError) as cm:
                mod.register_new_account()
        self.assertEqual(cf.call_count, 1)  # 429 不盲重试
        self.assertEqual(cm.exception.retry_after, 120)
        for k, v in [("serial_number", ""), ("os_version", "16.0.0"),
                     ("key_type", "curve25519"), ("tunnel_type", "wireguard"),
                     ("install_id", ""), ("fcm_token", ""), ("model", "PC")]:
            self.assertEqual(seen[k], v, k)
        self.assertNotIn("2022", seen["tos"])  # tos 当前 UTC
        self.assertIn("v0a5641", seen["url"])
    def test_parse_account_endpoint_and_tunnel_type(self):
        resp = {"id": "x", "token": "t", "account": {},
                "config": {"client_id": base64.b64encode(bytes([1,2,3])).decode(),
                           "interface": {"addresses": {"v4": "172.16.0.2/32"}},
                           "peers": [{"public_key": PEER,
                                      "endpoint": {"host": "engage.example.com",
                                                   "ports": [2408]}}]}}
        self.assertEqual(mod.parse_account(resp, PRIV)["endpoint"],
                         "engage.example.com:2408")
        resp["config"]["peers"][0]["endpoint"] = {}
        self.assertEqual(mod.parse_account(resp, PRIV)["endpoint"],
                         "engage.cloudflareclient.com:2408")
        resp["tunnel_type"] = "masque"
        with self.assertRaises(mod.CredError):
            mod.parse_account(resp, PRIV)
    def test_bind_license_readback(self):
        calls = []
        def fake_cf(method, url, body=None, token=None):
            calls.append((method, url))
            return {"account_type": "unlimited"} if method == "GET" else {}
        cand = self._fake_creds()
        with mock.patch.object(mod, "cf_request", side_effect=fake_cf):
            at = mod.bind_license(cand, "LIC")
        self.assertEqual(at, "unlimited")
        self.assertEqual([c[0] for c in calls], ["PUT", "GET"])
        self.assertTrue(calls[1][1].endswith("/account"))
    # tier-0
    def test_tier0_restart_changes_no_identity(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            probes = iter([self._pr("104.28.1.1"), self._pr("104.28.2.2")])
            with mock.patch.object(mod, "_probe_warp_ex",
                                   side_effect=lambda *a, **k: next(probes)), \
                 mock.patch.object(mod, "_restart_session",
                                   return_value={"attempted": True, "acked": True}), \
                 mock.patch.object(mod, "register_new_account") as reg:
                rc, out = self._run_rotate(self._rotate_args(
                    no_restart=False, probe_socks="127.0.0.1:40021"))
            self.assertEqual(rc, 0)
            self.assertEqual(out["data"]["method"], "restart")
            self.assertTrue(out["data"]["ip_changed"])
            self.assertFalse(out["data"]["identity_changed"])
            reg.assert_not_called()
    def test_tier0_no_feeder_skips_and_restart_only(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            with mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.1.1")):
                rc, out = self._run_rotate(self._rotate_args(
                    no_restart=False, restart_only=True))
            self.assertEqual(rc, 1)
            self.assertEqual(out["data"]["result"], "unchanged")
            self.assertIn("NO_FEEDER_TIER0_SKIPPED", out["data"]["warnings"])
            self.assertTrue(out["data"]["tried"][0]["skipped"])
    def test_tier0_unchanged_escalates_to_register(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            probes = iter([self._pr("104.28.1.1"), self._pr("104.28.1.1")])
            with mock.patch.object(mod, "_probe_warp_ex",
                                   side_effect=lambda *a, **k: next(probes)), \
                 mock.patch.object(mod, "_restart_session",
                                   return_value={"attempted": True, "acked": True}), \
                 mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.2.2")), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(
                    no_restart=False, probe_socks="127.0.0.1:40021",
                    final_probe_timeout=0))
            self.assertEqual(rc, 0)
            self.assertEqual(out["data"]["method"], "register")
    # Plus 顺序
    def test_plus_bind_before_probe_and_verify_plus(self):
        with tempfile.TemporaryDirectory() as d:
            old = self._fake_creds(); old["license"] = "LIC"
            old["account_type"] = "unlimited"
            self._home(d, old)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            order = []
            def fake_bind(c, lic):
                order.append("bind"); c["account_type"] = "unlimited"
                return "unlimited"
            probes = iter([self._pr("104.28.1.1", warp="plus")])
            def fake_probe(c, port, **k):
                order.append("probe")
                self.assertTrue(k.get("expect_plus"))
                return self._pr("104.28.2.2", warp="plus")
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "bind_license", side_effect=fake_bind), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, port, **k:
                                   next(probes) if not order else fake_probe(c, port, **k)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args())
            self.assertEqual(rc, 0)
            self.assertEqual(order, ["bind", "probe"])  # 先绑后探
            self.assertEqual(out["data"]["warp"], "plus")
    def test_plus_bind_not_effective_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            old = self._fake_creds(); old["license"] = "LIC"
            old["account_type"] = "unlimited"; self._home(d, old)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            seq = iter([self._pr("104.28.1.1", warp="plus"),
                        self._pr("104.28.2.2", warp="on", ok=False,
                                 error="warp=on 非 plus")])
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "bind_license", return_value="unlimited"), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, port, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(attempts=1))
            self.assertEqual(rc, 1)
            self.assertEqual(out["data"]["tried"][-1]["verdict"],
                             "plus_bind_not_effective")
            self.assertEqual(mod.load_creds()["account_id"], "old-id")
    def test_free_license_not_rebound(self):
        with tempfile.TemporaryDirectory() as d:
            old = self._fake_creds(); old["license"] = "FREE-LIC"
            self._home(d, old)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            seq = iter([self._pr("104.28.1.1"), self._pr("104.28.2.2")])
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "bind_license") as bind, \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, port, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args())
            self.assertEqual(rc, 0); bind.assert_not_called()
    # 短板
    def test_allow_same_ip_when_require_off(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.1.1")), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(
                    attempts=1, require_ip_change=False))
            self.assertEqual(rc, 0)
            self.assertFalse(out["data"]["ip_changed"])
            self.assertTrue(out["data"]["identity_changed"])
            self.assertEqual(out["data"]["result"], "unchanged")
    def test_identity_rotated_semantics(self):
        # rotated=true+result=unchanged: 换了身份但 IP 没变,
        # identity_rotated 与 identity_changed 一致(=True), 成败看 result/ip_changed
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.1.1")), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(
                    attempts=1, require_ip_change=False))
            data = out["data"]
            self.assertEqual(rc, 0)
            self.assertTrue(data["rotated"])  # 兼容字段保留
            self.assertEqual(data["result"], "unchanged")
            self.assertFalse(data["ip_changed"])
            self.assertTrue(data["identity_rotated"])
            self.assertEqual(data["identity_rotated"], data["identity_changed"])
        # tier-0 会话重启: rotated=true 但身份未换, identity_rotated=False
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            probes = iter([self._pr("104.28.1.1"), self._pr("104.28.2.2")])
            with mock.patch.object(mod, "_probe_warp_ex",
                                   side_effect=lambda *a, **k: next(probes)), \
                 mock.patch.object(mod, "_restart_session",
                                   return_value={"attempted": True, "acked": True}):
                rc, out = self._run_rotate(self._rotate_args(
                    no_restart=False, probe_socks="127.0.0.1:40021"))
            data = out["data"]
            self.assertEqual(rc, 0)
            self.assertTrue(data["rotated"])
            self.assertEqual(data["result"], "changed")
            self.assertTrue(data["ip_changed"])
            self.assertFalse(data["identity_rotated"])
            self.assertEqual(data["identity_rotated"], data["identity_changed"])
        # 未换成: identity_rotated=False 且字段必在(早期返回路径也归一化)
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            with mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.1.1")):
                rc, out = self._run_rotate(self._rotate_args(
                    no_restart=False, restart_only=True))
            data = out["data"]
            self.assertEqual(rc, 1)
            self.assertFalse(data["rotated"])
            self.assertFalse(data["identity_rotated"])
            self.assertEqual(data["identity_rotated"], data["identity_changed"])
    def test_final_probe_ip_differs_generation_increments_once(self):
        # RN 实测回归: 候选探活 IP != feeder 翻转后最终复测 IP 时,
        # manifest 只写一次、generation 只增 1, 且 egress 以最终复测为准
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            mod._save_rotate_state({"generation": 5})
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            feeder = iter([self._pr("104.28.1.1")])  # 旧出口探活
            def fake_feeder(*a, **k):
                try:
                    return next(feeder)
                except StopIteration:
                    return self._pr("104.28.3.3")  # 翻转后最终出口
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "_probe_warp_ex", side_effect=fake_feeder), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.2.2")), \
                 mock.patch.object(mod, "_write_manifest",
                                   wraps=mod._write_manifest) as write_man, \
                 mock.patch.object(mod, "cf_request", return_value={}), \
                 mock.patch.object(mod.time, "sleep", lambda x: None):
                rc, out = self._run_rotate(self._rotate_args(
                    probe_socks="127.0.0.1:40021", final_probe_timeout=1))
            data = out["data"]
            self.assertEqual(rc, 0)
            self.assertEqual(write_man.call_count, 1)  # 不双写
            self.assertEqual(data["manifest"]["generation"], 6)  # 只增 1
            self.assertEqual(data["manifest"]["egress_ip"], "104.28.3.3")
            self.assertEqual(data["new_exit_ip"], "104.28.3.3")
            self.assertTrue(data["ip_changed"])
            self.assertTrue(data["identity_rotated"])
            on_disk = json.loads(
                (pathlib.Path(d) / "state" / "manifest.json").read_text())
            self.assertEqual(on_disk["generation"], 6)
            self.assertEqual(on_disk["egress_ip"], "104.28.3.3")
            self.assertEqual(mod._load_rotate_state()["generation"], 6)
    def test_pool_exhausted_early_stop(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            st = {"observed_pool": {"104.28.1.1": {"loc": "US", "colo": "SJC",
                                                   "count": 3}}}
            mod._save_rotate_state(st)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            with mock.patch.object(mod, "register_new_account",
                                   return_value=cand) as reg, \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.1.1")), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(attempts=4))
            self.assertEqual(rc, 1)
            self.assertEqual(out["data"]["result"], "pool_exhausted_known_ips")
            self.assertLessEqual(reg.call_count, 2)  # 提前停不烧满 4
    def test_429_backoff_force_not_bypass(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            with mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.1.1")), \
                 mock.patch.object(mod, "register_new_account",
                                   side_effect=mod.CredError("HTTP 429",
                                   status=429, retry_after=30)), \
                 mock.patch.object(mod, "_jitter", return_value=0):
                rc, out = self._run_rotate(self._rotate_args())
                self.assertEqual(out["data"]["result"], "rate_limited")
                self.assertEqual(out["data"]["cooldown_remaining"], 60)
                rc2, out2 = self._run_rotate(self._rotate_args(force=True))
            self.assertEqual(rc2, 2)  # force 不绕 429
            self.assertEqual(out2["data"]["error_code"], "RATE_LIMITED_429")
    def test_daily_budget_force_not_bypass(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            from datetime import datetime, timezone
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            mod._save_rotate_state({"registrations": {"date": today, today: 24}})
            with mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.1.1")), \
                 mock.patch.object(mod, "register_new_account") as reg:
                rc, out = self._run_rotate(self._rotate_args(force=True))
            self.assertEqual(rc, 2)
            self.assertEqual(out["data"]["error_code"],
                             "REGISTRATION_BUDGET_EXHAUSTED")
            reg.assert_not_called()
    def test_probe_url_target_reject_and_colo(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            seq = iter([self._pr("104.28.1.1"),
                        self._pr("104.28.2.2", target_ok=False, target_status=403)])
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, port, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(
                    attempts=1, probe_url="https://example.com/"))
            self.assertEqual(rc, 1)
            self.assertEqual(out["data"]["tried"][-1]["verdict"],
                             "target_unreachable")
            self.assertEqual(out["data"]["tried"][-1]["colo"], "SJC")
    def test_delayed_delete_triggered_by_status(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            seq = iter([self._pr("104.28.1.1"), self._pr("104.28.2.2")])
            deletes = []
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, port, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request",
                                   side_effect=lambda m, u, **k: deletes.append(m) or {}):
                rc, out = self._run_rotate(self._rotate_args(old_delete_grace=10))
                self.assertEqual(deletes, [])  # 窗口内不注销
                pend = pathlib.Path(d)/"state"/"backups"/"pending-delete.json"
                data = json.loads(pend.read_text())
                data["entries"][0]["delete_after"] = 0
                pend.write_text(json.dumps(data))
                import io, contextlib
                with contextlib.redirect_stdout(io.StringIO()):
                    mod.cmd_status(type("A", (), {"json": True})())
            self.assertEqual(deletes, ["DELETE"])  # 到期由状态检查触发
            self.assertFalse(pend.exists())
    def test_avoid_ips_hard_filter(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            seq = iter([self._pr("104.28.1.1"), self._pr("104.28.2.2"),
                        self._pr("104.28.3.3")])
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, port, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(
                    attempts=2, avoid_ips="104.28.2.2"))
            self.assertEqual(rc, 0)
            self.assertEqual(out["data"]["new_exit_ip"], "104.28.3.3")
    # pool
    def _seed_pool(self, d, ip="104.28.9.9", score=80):
        cand = self._fake_creds(); cand["account_id"] = "pool-id"
        iid = mod._identity_id(cand)
        pool = {"entries": [{"identity_id": iid, "created_at": int(__import__("time").time()),
                "exit_ip": ip, "loc": "US", "colo": "SJC", "warp_mode": "on",
                "score": score, "hard_ok": True,
                "last_probe_at": int(__import__("time").time()),
                "status": "standby", "reputation_unverified": True}],
                "next_refill_at": 0}
        mod._save_pool(pool)
        mod._write_600(mod._pool_dir()/"creds"/f"{iid}.json", json.dumps(cand))
        return iid
    def test_pool_first_rotate_and_cooldown_120(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d); self._seed_pool(d)
            seq = iter([self._pr("104.28.1.1"), self._pr("104.28.9.9")])
            with mock.patch.object(mod, "register_new_account") as reg, \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, port, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(source="pool_first"))
            self.assertEqual(rc, 0)
            self.assertEqual(out["data"]["method"], "pool")
            self.assertEqual(out["data"]["cooldown_remaining"], 120)
            reg.assert_not_called()
            self.assertEqual(mod._load_pool()["entries"], [])
    def test_pool_all_bad_pool_only_stops(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d); self._seed_pool(d, ip="104.28.1.1")  # 与当前同 IP
            with mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.1.1")):
                rc, out = self._run_rotate(self._rotate_args(source="pool_only"))
            self.assertEqual(rc, 1)
            self.assertEqual(out["data"]["result"], "pool_exhausted_known_ips")
    def test_pool_refill_status_prune_perms(self):
        import argparse, io, contextlib
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "pool-id"
            args = argparse.Namespace(json=True, pool_cmd="refill", target=0,
                                      force=False, daily_budget=24,
                                      probe_port=40098, probe_url=None,
                                      keep_remote=False)
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.9.9")):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = mod.cmd_pool(args)
            out = json.loads(buf.getvalue())
            self.assertEqual(rc, 0); self.assertTrue(out["data"]["refilled"])
            self.assertEqual(out["data"]["target"], 3)
            self.assertGreater(out["data"]["next_refill_at"], 0)
            credf = list((pathlib.Path(d)/"state"/"pool"/"creds").glob("*.json"))[0]
            self.assertEqual(oct(credf.stat().st_mode)[-3:], "600")
            self.assertEqual(oct(credf.parent.parent.stat().st_mode)[-3:], "700")
            man = json.loads((pathlib.Path(d)/"state"/"pool"/"manifest.json").read_text())
            self.assertNotIn("private_key", json.dumps(man))  # manifest 非密
            self.assertNotIn("pool-id", json.dumps(man))  # 不用 account_id 原文
            # 间隔未到再补被拒
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                rc = mod.cmd_pool(args)
            self.assertEqual(json.loads(buf.getvalue())["data"]["reason"],
                             "refill_interval")
            # prune 超龄
            pool = mod._load_pool()
            pool["entries"][0]["created_at"] = 0; mod._save_pool(pool)
            args.pool_cmd = "prune"
            with mock.patch.object(mod, "cf_request", return_value={}), \
                 contextlib.redirect_stdout(io.StringIO()) as buf:
                rc = mod.cmd_pool(args)
            self.assertEqual(len(json.loads(buf.getvalue())["data"]["removed"]), 1)
    def test_health_score_gates(self):
        good = mod.health_score(self._pr("1.2.3.4", target_ok=True))
        self.assertTrue(good["hard_ok"]); self.assertGreaterEqual(good["score"], 70)
        bad = mod.health_score(self._pr("1.2.3.4", target_ok=False))
        self.assertFalse(bad["hard_ok"])
        unver = mod.health_score(self._pr("1.2.3.4"))
        self.assertTrue(unver["reputation_unverified"])
    # MCP / 审计 / manifest
    def test_dry_run_and_idempotency_and_audit(self):
        with tempfile.TemporaryDirectory() as d:
            old = self._fake_creds(); old["license"] = "SECRET-LIC-123"
            self._home(d, old)
            with mock.patch.object(mod, "register_new_account") as reg:
                rc, out = self._run_rotate(self._rotate_args(dry_run=True))
            self.assertEqual(rc, 0); self.assertTrue(out["data"]["dry_run"])
            reg.assert_not_called()
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            seq = iter([self._pr("104.28.1.1"), self._pr("104.28.2.2")])
            with mock.patch.object(mod, "register_new_account",
                                   return_value=cand) as reg, \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, port, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(
                    idempotency_key="k1"))
                rc2, out2 = self._run_rotate(self._rotate_args(
                    idempotency_key="k1"))
            self.assertEqual(reg.call_count, 1)  # 幂等不重复注册
            self.assertTrue(out2["data"]["idempotent_replay"])
            audit = (pathlib.Path(d)/"state"/"audit.log.jsonl").read_text()
            self.assertNotIn("SECRET-LIC-123", audit)
            self.assertNotIn("old-token", audit)
            self.assertNotIn("old-id", audit)
            self.assertEqual(oct((pathlib.Path(d)/"state"/"audit.log.jsonl")
                                 .stat().st_mode)[-3:], "600")
    def test_tools_contract(self):
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            mod.cmd_tools(type("A", (), {"json": True})())
        tools = {t["name"]: t for t in json.loads(buf.getvalue())["data"]["tools"]}
        props = tools["warp_rotate"]["input_schema"]["properties"]
        for k in ("dry_run", "idempotency_key", "async", "source", "drain_seconds"):
            self.assertIn(k, props)
        self.assertIn("warp_operation", tools)
        self.assertEqual(tools["warp_rotate"]["result_enum"], mod.RESULTS)
    def test_manifest_ack_contract(self):
        import argparse, io, contextlib
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            seq = iter([self._pr("104.28.1.1"), self._pr("104.28.2.2")])
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, port, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(drain_seconds=30))
            man = out["data"]["manifest"]
            self.assertEqual(man["drain_seconds"], 30)
            self.assertNotIn("private_key", json.dumps(man))
            self.assertNotIn("new-id", json.dumps(man))
            ack_args = argparse.Namespace(json=True, kernel="xray",
                                          generation=man["generation"],
                                          status="ok")
            with contextlib.redirect_stdout(io.StringIO()):
                mod.cmd_ack(ack_args)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                mod.cmd_manifest(type("A", (), {"json": True})())
            got = json.loads(buf.getvalue())["data"]
            self.assertEqual(got["acks"][0]["kernel"], "xray")
    def test_cli_pool_operation_async_dry(self):
        with tempfile.TemporaryDirectory() as d:
            home = self._home_with_creds(d)
            r = run_cli(["pool", "status", "--json"], home)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["data"]["target"], 3)
            r = run_cli(["rotate", "--dry-run", "--json"], home)
            self.assertTrue(json.loads(r.stdout)["data"]["dry_run"])
            r = run_cli(["operation", "nope", "--json"], home)
            self.assertEqual(r.returncode, 3)
            r = run_cli(["tools", "--json"], home)
            names = [t["name"] for t in json.loads(r.stdout)["data"]["tools"]]
            self.assertIn("warp_operation", names)
    def test_cli_async_operation_lifecycle(self):
        # async + restart-only 无 feeder: 子进程本地完成, 不触网
        with tempfile.TemporaryDirectory() as d:
            home = self._home_with_creds(d)
            r = run_cli(["rotate", "--async", "--restart-only",
                         "--skip-old-probe", "--json"], home)
            self.assertEqual(r.returncode, 0, r.stderr)
            op = json.loads(r.stdout)["data"]["operation_id"]
            import time as _t
            for _ in range(40):
                r = run_cli(["operation", op, "--json"], home)
                if json.loads(r.stdout)["data"].get("status") in ("done", "failed"):
                    break
                _t.sleep(0.25)
            self.assertIn(json.loads(r.stdout)["data"]["status"],
                          ("done", "failed"))

    def test_rotate_lock_and_make_before_break(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            # 0.5.1 flock: 锁文件残留不算占用, 真持有 flock 才报进行中
            import fcntl as _fcntl
            lockp = pathlib.Path(d)/"state"/"rotate.lock"
            lockp.parent.mkdir(parents=True, exist_ok=True)
            _lfd = os.open(lockp, os.O_WRONLY | os.O_CREAT, 0o600)
            _fcntl.flock(_lfd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
            try:
                rc, out = self._run_rotate(self._rotate_args())
            finally:
                _fcntl.flock(_lfd, _fcntl.LOCK_UN); os.close(_lfd)
            self.assertEqual(rc, 2)
            self.assertEqual(out["data"]["error_code"], "ROTATE_IN_PROGRESS")
        # make-before-break: 新 feeder 探活失败保留旧, 成功才翻转
        class FakeProc:
            def __init__(self): self.dead = False
            def poll(self): return None
            def terminate(self): self.dead = True
            def wait(self, timeout=5): return 0
            def kill(self): self.dead = True
        spawned = []
        def spawn(c, port):
            pr = FakeProc(); spawned.append((port, pr)); return pr
        old_proc = FakeProc()
        proc, flipped = mod._make_before_break(
            spawn, {}, old_proc, 40021,
            probe=lambda hp: {"ok": False}, tries=2)
        self.assertFalse(flipped); self.assertIs(proc, old_proc)
        self.assertFalse(old_proc.dead)
        with mock.patch.object(mod.time, "sleep", lambda x: None):
            proc, flipped = mod._make_before_break(
                spawn, {}, old_proc, 40021,
                probe=lambda hp: {"ok": True}, tries=2)
        self.assertTrue(flipped); self.assertTrue(old_proc.dead)
        self.assertEqual(spawned[-1][0], 40021)  # 翻转回主端口

class T051(unittest.TestCase):
    """0.5.1 严格审核修复单测(P1 12条 + P2, mock 网络)。"""
    _fake_creds = T._fake_creds
    _rotate_args = T._rotate_args
    _pr = T._pr
    _run_rotate = T._run_rotate
    def _home(self, d, creds=None):
        os.environ["WARP_CORE_HOME"] = d
        mod.save_creds(creds or self._fake_creds())
    def _seed_pool(self, d, ip="104.28.9.9", score=80, account_id="pool-id"):
        cand = self._fake_creds(); cand["account_id"] = account_id
        iid = mod._identity_id(cand)
        import time as _t
        pool = {"entries": [{"identity_id": iid, "created_at": int(_t.time()),
                "exit_ip": ip, "loc": "US", "colo": "SJC", "warp_mode": "on",
                "score": score, "hard_ok": True,
                "last_probe_at": int(_t.time()), "status": "standby",
                "reputation_unverified": True}], "next_refill_at": 0}
        mod._save_pool(pool)
        mod._write_600(mod._pool_dir()/"creds"/f"{iid}.json", json.dumps(cand))
        return iid
    def _run_cmd(self, fn, args):
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = fn(args)
        return rc, json.loads(buf.getvalue())
    def _plus_old(self):
        old = self._fake_creds(); old["license"] = "LIC"
        old["account_type"] = "unlimited"; return old

    def test_pool_plus_candidate_bind_and_consume(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d, self._plus_old()); self._seed_pool(d)
            def fake_bind(c, lic):
                c["license"] = lic; c["license_readback"] = "unconfirmed"
                return ""
            seq = iter([self._pr("104.28.1.1", warp="plus"),
                        self._pr("104.28.9.9", warp="plus")])
            with mock.patch.object(mod, "bind_license", side_effect=fake_bind), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, p, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(source="pool_first"))
            self.assertEqual(rc, 0, out)
            self.assertEqual(out["data"]["method"], "pool")
            self.assertEqual(out["data"]["account_type"], "unlimited")
            self.assertEqual(out["data"]["license_readback"],
                             "confirmed_by_probe")
            self.assertEqual(mod._load_pool()["entries"], [])
    def test_pool_plus_bind_failure_marks_entry(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d, self._plus_old()); iid = self._seed_pool(d)
            err = mod.CredError("CF API PUT -> HTTP 403: device limit exceeded",
                                status=403)
            with mock.patch.object(mod, "bind_license", side_effect=err), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.1.1", warp="plus")), \
                 mock.patch.object(mod, "register_new_account") as reg:
                rc, out = self._run_rotate(self._rotate_args(source="pool_first"))
            self.assertEqual(rc, 1)
            self.assertEqual(out["data"]["error_code"], "PLUS_DEVICE_LIMIT")
            reg.assert_not_called()
            e = mod._load_pool()["entries"][0]
            self.assertEqual(e["status"], "plus_bind_failed")
            self.assertFalse(e["hard_ok"]); self.assertFalse(e["license_bound"])
    def test_ack_timeout_partial_and_failed_status(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            seq = iter([self._pr("104.28.1.1"), self._pr("104.28.2.2")])
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, p, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(
                    attempts=1, expect_ack="xray,sing-box", ack_timeout=1))
            self.assertEqual(rc, 1)
            self.assertEqual(out["data"]["result"], "partial")
            self.assertEqual(out["data"]["error_code"], "FOLLOW_ACK_TIMEOUT")
            self.assertEqual(sorted(out["data"]["ack_missing"]),
                             ["sing-box", "xray"])
            self.assertFalse(out["data"]["old_account_delete_scheduled"])
            self.assertFalse((pathlib.Path(d)/"state"/"backups"/
                              "pending-delete.json").exists())
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            ackd = pathlib.Path(d)/"state"/"acks"; ackd.mkdir(parents=True)
            (ackd/"xray.json").write_text(json.dumps(
                {"kernel": "xray", "generation": 1, "status": "failed"}))
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            seq = iter([self._pr("104.28.1.1"), self._pr("104.28.2.2")])
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, p, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(
                    attempts=1, expect_ack="xray", ack_timeout=5))
            self.assertEqual(out["data"]["result"], "partial")
            self.assertEqual(out["data"]["error_code"], "FOLLOW_ACK_FAILED")
            self.assertEqual(out["data"]["ack_failed"], ["xray"])
    def test_ack_kernel_traversal_rejected(self):
        import argparse
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            rc, out = self._run_cmd(mod.cmd_ack, argparse.Namespace(
                json=True, kernel="../evil", generation=1, status="ok"))
            self.assertEqual(rc, 2)
            self.assertFalse((pathlib.Path(d)/"evil.json").exists())
            rc, out = self._run_cmd(mod.cmd_operation, argparse.Namespace(
                json=True, operation_id="../../etc/passwd"))
            self.assertEqual(rc, 2)
            rc, out = self._run_rotate(self._rotate_args(
                operation_id="../evil"))
            self.assertEqual(rc, 2)
            self.assertEqual(out["data"]["error_code"], "INVALID_ARGUMENT")
    def test_idempotency_concurrent_same_key(self):
        import threading, time as _t
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            def slow_reg():
                _t.sleep(0.6); return dict(cand)
            def probe(c, p, **k):
                return self._pr("104.28.1.1" if c.get("account_id") == "old-id"
                                else "104.28.2.2")
            rcs = []
            with mock.patch.object(mod, "register_new_account",
                                   side_effect=slow_reg) as reg, \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=probe), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                import io, contextlib
                with contextlib.redirect_stdout(io.StringIO()):
                    ts = [threading.Thread(target=lambda: rcs.append(
                        mod.cmd_rotate(self._rotate_args(
                            attempts=1, idempotency_key="conc1"))))
                        for _ in range(2)]
                    [t.start() for t in ts]; [t.join() for t in ts]
                    rc3 = mod.cmd_rotate(self._rotate_args(
                        attempts=1, idempotency_key="conc1"))
            self.assertEqual(sorted(rcs), [0, 2])  # 一成一锁忙
            self.assertEqual(rc3, 0)  # 同键回放
            self.assertEqual(reg.call_count, 1)
    def test_idempotency_key_args_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            seq = iter([self._pr("104.28.1.1"), self._pr("104.28.2.2")])
            with mock.patch.object(mod, "register_new_account",
                                   return_value=cand) as reg, \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, p, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(
                    attempts=1, idempotency_key="k9"))
                self.assertEqual(rc, 0)
                rc2, out2 = self._run_rotate(self._rotate_args(
                    attempts=2, idempotency_key="k9"))
            self.assertEqual(rc2, 2)
            self.assertEqual(out2["data"]["error_code"],
                             "IDEMPOTENCY_KEY_ARGS_MISMATCH")
            self.assertEqual(reg.call_count, 1)
    def test_plus_bind_get_fail_keeps_plus(self):
        cand = self._fake_creds()
        def fake_cf(method, url, body=None, token=None):
            if method == "GET":
                raise mod.CredError("HTTP 500", status=500)
            return {}
        with mock.patch.object(mod, "cf_request", side_effect=fake_cf):
            at = mod.bind_license(cand, "LIC")
        self.assertEqual(at, "")
        self.assertEqual(cand["license_readback"], "unconfirmed")
        with tempfile.TemporaryDirectory() as d:
            self._home(d, self._plus_old())
            cand2 = self._fake_creds(); cand2["account_id"] = "new-id"
            def fake_bind(c, lic):
                c["license"] = lic; c["license_readback"] = "unconfirmed"
                return ""
            seq = iter([self._pr("104.28.1.1", warp="plus"),
                        self._pr("104.28.2.2", warp="plus")])
            with mock.patch.object(mod, "register_new_account", return_value=cand2), \
                 mock.patch.object(mod, "bind_license", side_effect=fake_bind), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, p, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(attempts=1))
            self.assertEqual(rc, 0, out)
            self.assertEqual(out["data"]["account_type"], "unlimited")
            self.assertEqual(mod.load_creds()["account_type"], "unlimited")
    def test_plus_bind_429_backoff(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d, self._plus_old())
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            err = mod.CredError("HTTP 429", status=429, retry_after=10)
            with mock.patch.object(mod, "register_new_account",
                                   return_value=cand) as reg, \
                 mock.patch.object(mod, "bind_license", side_effect=err), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.1.1", warp="plus")), \
                 mock.patch.object(mod, "_jitter", return_value=0):
                rc, out = self._run_rotate(self._rotate_args(attempts=3))
            self.assertEqual(out["data"]["result"], "rate_limited")
            self.assertEqual(reg.call_count, 1)  # 429 立停不继续注册
            self.assertGreater(mod._load_rotate_state()["rate_limit"]["until"], 0)
    def test_pending_delete_queue_multi_and_retry(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            a = self._fake_creds(); a["account_id"] = "a-id"
            b = self._fake_creds(); b["account_id"] = "b-id"
            mod._schedule_old_delete(a, 10, False)
            mod._schedule_old_delete(b, 10, False)
            entries = mod._load_pending()
            self.assertEqual(len(entries), 2)  # 多条目不互相覆盖
            for e in entries: e["delete_after"] = 0
            mod._save_pending(entries)
            calls = []
            def fake_cf(method, url, body=None, token=None):
                calls.append(url)
                if len(calls) == 1:
                    raise mod.CredError("HTTP 500", status=500)
                return {}
            with mock.patch.object(mod, "cf_request", side_effect=fake_cf):
                mod._process_pending_delete()
                left = mod._load_pending()
                self.assertEqual(len(left), 1)  # 失败保留, 成功移除
                self.assertEqual(left[0]["attempts"], 1)
                self.assertIn("注销失败", left[0]["last_error"])
                mod._process_pending_delete()
            self.assertEqual(mod._load_pending(), [])
            self.assertFalse(mod._pending_path().exists())
            # 0.5.0 单槽格式迁移
            mod._pending_path().parent.mkdir(parents=True, exist_ok=True)
            mod._pending_path().write_text(json.dumps(
                {"creds": a, "delete_after": 0, "identity_id": "x"}))
            self.assertEqual(len(mod._load_pending()), 1)
    def test_corrupt_state_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            sp = pathlib.Path(d)/"state"/"rotate-state.json"
            sp.write_text("not json{")
            with mock.patch.object(mod, "register_new_account") as reg:
                rc, out = self._run_rotate(self._rotate_args())
            self.assertEqual(rc, 2)
            self.assertEqual(out["data"]["error_code"], "STATE_CORRUPT")
            self.assertEqual(sp.read_text(), "not json{")  # 未静默重置
            reg.assert_not_called()
            sp.unlink()
            pp = pathlib.Path(d)/"state"/"pool"; pp.mkdir(parents=True)
            (pp/"manifest.json").write_text("{bad")
            with self.assertRaises(mod.CredError):
                mod._load_pool()
            (pp/"manifest.json").unlink()
            bp = pathlib.Path(d)/"state"/"backups"; bp.mkdir(parents=True)
            (bp/"pending-delete.json").write_text("{bad")
            with self.assertRaises(mod.CredError):
                mod._process_pending_delete()
    def test_register_respects_429_budget(self):
        import argparse, time as _t
        def reg_args(**kw):
            base = dict(json=True, force=True, daily_budget=24,
                        old_delete_grace=86400, keep_old=False,
                        bypass_cooldown=False)
            base.update(kw); return argparse.Namespace(**base)
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            mod._save_rotate_state({"rate_limit":
                                    {"count": 1, "until": int(_t.time()) + 600}})
            with mock.patch.object(mod, "register_new_account") as reg:
                rc, out = self._run_cmd(mod.cmd_register, reg_args())
            self.assertEqual(rc, 2); reg.assert_not_called()
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            from datetime import datetime, timezone
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            mod._save_rotate_state({"registrations": {"date": today, today: 24}})
            with mock.patch.object(mod, "register_new_account") as reg:
                rc, out = self._run_cmd(mod.cmd_register, reg_args())
            self.assertEqual(rc, 2); reg.assert_not_called()
            self.assertEqual(out["data"]["error_code"],
                             "REGISTRATION_BUDGET_EXHAUSTED")
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            mod._save_rotate_state({"cooldown_until": int(_t.time()) + 600})
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            with mock.patch.object(mod, "register_new_account",
                                   return_value=cand) as reg, \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_cmd(mod.cmd_register, reg_args())
                self.assertEqual(rc, 2); reg.assert_not_called()  # 冷却门
                rc, out = self._run_cmd(mod.cmd_register,
                                        reg_args(bypass_cooldown=True))
            self.assertEqual(rc, 0, out)
            self.assertTrue(pathlib.Path(out["data"]["backup"]).is_file())
            self.assertEqual(out["data"]["manifest"]["generation"], 1)
            self.assertEqual(len(mod._load_pending()), 1)  # 旧账号延迟注销
            self.assertEqual(out["data"]["budget_remaining"], 23)
    def test_final_probe_down_partial(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            feeder = iter([self._pr("104.28.1.1")])
            def fake_feeder(*a, **k):
                try: return next(feeder)
                except StopIteration:
                    return self._pr("", ok=False, warp="", error="down")
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "_probe_warp_ex", side_effect=fake_feeder), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.2.2")), \
                 mock.patch.object(mod, "cf_request", return_value={}), \
                 mock.patch.object(mod.time, "sleep", lambda x: None):
                rc, out = self._run_rotate(self._rotate_args(
                    attempts=1, probe_socks="127.0.0.1:40021",
                    final_probe_timeout=1))
            self.assertEqual(rc, 1)
            self.assertEqual(out["data"]["result"], "partial")
            self.assertTrue(out["data"]["final_probe_failed"])
            self.assertEqual(out["data"]["error_code"], "FINAL_PROBE_FAILED")
            self.assertTrue(out["data"]["identity_changed"])  # 已切换明说
            self.assertFalse(out["data"]["old_account_delete_scheduled"])
    def test_pool_target_ip_enforced(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d); self._seed_pool(d, ip="104.28.9.9")
            with mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("104.28.1.1")) as probe, \
                 mock.patch.object(mod, "register_new_account") as reg:
                rc, out = self._run_rotate(self._rotate_args(
                    source="pool_only", target_ip="104.28.8.8"))
            self.assertEqual(rc, 1)
            self.assertEqual(out["data"]["tried"][0]["verdict"],
                             "known_not_target")
            self.assertEqual(probe.call_count, 1)  # 只探旧出口, 不烧现货
            reg.assert_not_called()
            self.assertEqual(len(mod._load_pool()["entries"]), 1)
        # tier-0 同样受 target 约束
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            probes = iter([self._pr("104.28.1.1"), self._pr("104.28.2.2")])
            with mock.patch.object(mod, "_probe_warp_ex",
                                   side_effect=lambda *a, **k: next(probes)), \
                 mock.patch.object(mod, "_restart_session",
                                   return_value={"attempted": True, "acked": True}):
                rc, out = self._run_rotate(self._rotate_args(
                    no_restart=False, restart_only=True,
                    probe_socks="127.0.0.1:40021",
                    target_ip="104.28.3.3"))
            self.assertEqual(rc, 1)
            self.assertEqual(out["data"]["tried"][-1]["verdict"], "not_target")
    def test_pool_refill_probe_fail_not_pooled_and_reprobe_writeback(self):
        import argparse
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "pool-id"
            args = argparse.Namespace(json=True, pool_cmd="refill", target=0,
                                      force=False, daily_budget=24,
                                      probe_port=40098, probe_url=None,
                                      keep_remote=False)
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   return_value=self._pr("", ok=False)), \
                 mock.patch.object(mod, "cf_request", return_value={}) as cf:
                rc, out = self._run_cmd(mod.cmd_pool, args)
            self.assertEqual(rc, 1)
            self.assertFalse(out["data"]["refilled"])
            self.assertEqual(mod._load_pool()["entries"], [])  # 不占位
            self.assertEqual(cf.call_count, 1)  # 候选已注销清理
        with tempfile.TemporaryDirectory() as d:
            self._home(d); self._seed_pool(d)
            seq = iter([self._pr("104.28.1.1"),
                        self._pr("104.28.9.9", ok=False, warp="")])
            with mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, p, **k: next(seq)):
                rc, out = self._run_rotate(self._rotate_args(source="pool_only"))
            self.assertEqual(rc, 1)
            e = mod._load_pool()["entries"][0]
            self.assertFalse(e["hard_ok"])  # 复探失败回写
            self.assertEqual(e["status"], "unhealthy")
            args = argparse.Namespace(json=True, pool_cmd="prune", target=0,
                                      force=False, daily_budget=24,
                                      probe_port=40098, probe_url=None,
                                      keep_remote=False)
            with mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_cmd(mod.cmd_pool, args)
            self.assertEqual(len(out["data"]["removed"]), 1)  # prune 删死条目
    def test_param_validation_and_dry_run_blockers(self):
        import argparse, time as _t
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            for kw in (dict(daily_budget=0), dict(daily_budget=101),
                       dict(cooldown=-1), dict(attempt_gap=99999),
                       dict(attempts=0), dict(target_ip="999.1.1.1")):
                rc, out = self._run_rotate(self._rotate_args(**kw))
                self.assertEqual(rc, 2, kw)
                self.assertEqual(out["data"]["error_code"], "INVALID_ARGUMENT")
            rc, out = self._run_cmd(mod.cmd_pool, argparse.Namespace(
                json=True, pool_cmd="refill", target=-1, force=False,
                daily_budget=24, probe_port=40098, probe_url=None,
                keep_remote=False))
            self.assertEqual(rc, 2)
            mod._save_rotate_state({"cooldown_until": int(_t.time()) + 900})
            with mock.patch.object(mod, "register_new_account") as reg:
                rc, out = self._run_rotate(self._rotate_args(dry_run=True))
            self.assertEqual(rc, 0)
            self.assertTrue(out["data"]["would_block"])
            self.assertEqual(out["data"]["blockers"][0]["kind"], "cooldown")
            reg.assert_not_called()
    def test_retry_after_not_capped_and_status_reserved_hidden(self):
        import argparse
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            with mock.patch.object(mod, "_jitter", return_value=0):
                wait = mod._note_429({}, mod.CredError(
                    "HTTP 429", status=429, retry_after=7200))
            self.assertEqual(wait, 7200)  # 不封顶 3600
            rc, out = self._run_cmd(mod.cmd_status,
                                    argparse.Namespace(json=True))
            self.assertNotIn("reserved", out["data"])
            self.assertIn("pending_delete", out["data"])
    def test_tier0_transient_retry_no_1800(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            probes = iter([self._pr("104.28.1.1"),
                           self._pr("", ok=False, warp=""),
                           self._pr("", ok=False, warp=""),
                           self._pr("104.28.2.2")])
            with mock.patch.object(mod, "_probe_warp_ex",
                                   side_effect=lambda *a, **k: next(probes)), \
                 mock.patch.object(mod, "_restart_session",
                                   return_value={"attempted": True, "acked": True}), \
                 mock.patch.object(mod.time, "sleep", lambda x: None):
                rc, out = self._run_rotate(self._rotate_args(
                    no_restart=False, probe_socks="127.0.0.1:40021"))
            self.assertEqual(rc, 0, out)  # 单次空重试后成功
            self.assertEqual(out["data"]["method"], "restart")
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            probes = iter([self._pr("104.28.1.1")] +
                          [self._pr("", ok=False, warp="")] * 3)
            with mock.patch.object(mod, "_probe_warp_ex",
                                   side_effect=lambda *a, **k: next(probes)), \
                 mock.patch.object(mod, "_restart_session",
                                   return_value={"attempted": True, "acked": True}), \
                 mock.patch.object(mod.time, "sleep", lambda x: None):
                rc, out = self._run_rotate(self._rotate_args(
                    no_restart=False, restart_only=True,
                    probe_socks="127.0.0.1:40021"))
            self.assertEqual(rc, 1)
            self.assertEqual(out["data"]["cooldown_remaining"], 120)
            self.assertIn("TIER0_TRANSIENT_PROBE", out["data"]["warnings"])
    def test_probe_url_tried_sanitized(self):
        with tempfile.TemporaryDirectory() as d:
            self._home(d)
            cand = self._fake_creds(); cand["account_id"] = "new-id"
            seq = iter([self._pr("104.28.1.1"),
                        self._pr("104.28.2.2", target_ok=False,
                                 target_status=403)])
            with mock.patch.object(mod, "register_new_account", return_value=cand), \
                 mock.patch.object(mod, "probe_creds_exit_ex",
                                   side_effect=lambda c, p, **k: next(seq)), \
                 mock.patch.object(mod, "cf_request", return_value={}):
                rc, out = self._run_rotate(self._rotate_args(
                    attempts=1,
                    probe_url="https://example.com/secret?token=abc123"))
            t = out["data"]["tried"][-1]
            self.assertEqual(t["verdict"], "target_unreachable")
            self.assertEqual(t["target_host"], "example.com")
            self.assertFalse(t["target_ok"])
            self.assertNotIn("abc123", json.dumps(out))
            self.assertNotIn("secret", json.dumps(out))


if __name__ == "__main__":
    unittest.main()
