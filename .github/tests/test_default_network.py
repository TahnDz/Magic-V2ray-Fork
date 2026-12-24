"""Run the production detector against netd rule fixtures; no device changes.

Run: python3 -m unittest discover -s .github/tests
"""
import base64
from pathlib import Path
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest


class DefaultNetworkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = (Path(__file__).resolve().parents[2] / "service.sh").read_text()
        start = source.index("detect_auto_table() {\n")
        end = source.index("\n}", start) + len("\n}")
        cls.detector = source[start:end]

    def detect(self, rules):
        # Only the detector is evaluated, so service startup/iptables never run.
        script = "fixture_ip() { cat; }\nip=fixture_ip\n" + self.detector + "\ndetect_auto_table\n"
        result = subprocess.run(
            [shutil.which("sh"), "-c", script], input=rules,
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_full_range_wifi_default(self):
        rules = "29998: from all fwmark 0x0/0xffff iif lo uidrange 0-2147483647 lookup wlan0 \n"
        self.assertEqual(self.detect(rules), "wlan0")

    def test_full_range_mobile_default(self):
        rules = "29998: from all fwmark 0x0/0xffff iif lo uidrange 0-2147483647 lookup rmnet_data2\n"
        self.assertEqual(self.detect(rules), "rmnet_data2")

    def test_narrow_uid_routes_do_not_override_global_default(self):
        rules = (
            "29040: from all fwmark 0x0/0xffff iif lo uidrange 10147-10147 lookup other0\n"
            "29040: from all fwmark 0x0/0xffff iif lo uidrange 10000-19999 lookup tun0\n"
            "29998: from all fwmark 0x0/0xffff iif lo uidrange 0-2147483647 lookup wlan0\n"
        )
        self.assertEqual(self.detect(rules), "wlan0")

    def test_legacy_default_with_trailing_whitespace(self):
        rules = "31000: from all fwmark 0x0/0xffff iif lo lookup wlan0 \t\n"
        self.assertEqual(self.detect(rules), "wlan0")

    def test_numeric_table_is_returned_for_existing_resolver(self):
        rules = "29998: from all fwmark 0x0/0xffff iif lo uidrange 0-2147483647 lookup 1026\n"
        self.assertEqual(self.detect(rules), "1026")

    def test_only_narrow_uid_routes_yield_no_default(self):
        rules = "29040: from all fwmark 0x0/0xffff iif lo uidrange 10147-10147 lookup tun0\n"
        self.assertEqual(self.detect(rules), "")

    def test_unrelated_marks_are_ignored(self):
        rules = (
            "15998: from all fwmark 0x10064/0x1ffff iif lo uidrange 0-2147483647 lookup other0\n"
            "29998: from all fwmark 0x0/0xffff iif lo uidrange 0-2147483647 lookup wlan0\n"
        )
        self.assertEqual(self.detect(rules), "wlan0")

    def test_empty_rules_yield_no_default(self):
        self.assertEqual(self.detect(""), "")


def _service_function(source, name):
    start = source.index(name + "() {\n")
    end = source.index("\n}", start) + len("\n}")
    return source[start:end]


SERVICE_SOURCE = (Path(__file__).resolve().parents[2] / "service.sh").read_text()

# Stubs for everything that would touch the device. The rule matcher itself,
# the legacy fallback and the config resolution are the production functions.
TRIGGER_STUBS = r"""
log() { :; }
query_settings() {
    case "$1" in
        networkMode) printf '%s\n' "$NETWORK_MODE" ;;
        mobileDataSubId) printf '%s\n' "$MOBILE_SUB" ;;
        triggerEnabled) printf '%s\n' "$LEGACY_TRIGGER" ;;
    esac
}
query_trigger_settings() {
    [ -s "$TRIGGER_FILE" ] || return 0
    case "$1" in
        enabled) printf '%s\n' "$TRIGGER_ENABLED" ;;
        networkMode) printf '%s\n' "$TRIGGER_MODE" ;;
        mobileDataSubId) printf '%s\n' "$TRIGGER_SUB" ;;
    esac
}
mobile_iface_sub_id() {
    case "$1" in
        rmnet_data1) printf '4\n' ;;
        rmnet_data2) printf '1\n' ;;
        *) printf '\n' ;;
    esac
}
current_wifi_ssid() { printf '%s\n' "$WIFI_SSID"; }
"""

TRIGGER_FUNCTIONS = [
    "is_mobile_data_iface",
    "network_trigger_enabled",
    "network_trigger_enabled_raw",
    "legacy_trigger_mode",
    "legacy_trigger_sub_id",
    "effective_network_mode",
    "trigger_rules_lines",
    "trigger_rule_matches",
    "trigger_match_for_iface",
    "trigger_config_file",
    "manual_start_active_for",
    "network_mode_allows_interface",
]


def b64(text):
    return base64.b64encode(text.encode()).decode()


class TriggerRuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.functions = "\n".join(_service_function(SERVICE_SOURCE, n) for n in TRIGGER_FUNCTIONS)

    def run_shell(self, body, rules=None, trigger=None, configs=(), **env_overrides):
        with tempfile.TemporaryDirectory() as data_dir:
            data = Path(data_dir)
            env = os.environ.copy()
            env.update({
                "DATADIR": data_dir,
                "CONFIG_NAME": "config.v2.json",
                "TRIGGER_FILE": str(data / "trigger.base64"),
                "TRIGGER_RULES_FILE": str(data / "trigger_rules.list"),
                "TRIGGER_CONFIG_DIR": str(data / "trigger_configs"),
                "ENGINE_TARGET_FILE": str(data / "engine_target"),
                "MANUAL_START_FLAG": str(data / "manual_start"),
                "NETWORK_MODE": "0",
                "MOBILE_SUB": "auto",
                "LEGACY_TRIGGER": "",
                "TRIGGER_ENABLED": "true",
                "TRIGGER_MODE": "0",
                "TRIGGER_SUB": "auto",
                "WIFI_SSID": "",
            })
            env.update({k: str(v) for k, v in env_overrides.items()})
            if trigger is not None:
                (data / "trigger.base64").write_text(trigger)
            if rules is not None:
                (data / "trigger_rules.list").write_text("".join(line + "\n" for line in rules))
            if configs:
                (data / "trigger_configs").mkdir()
                for name in configs:
                    (data / "trigger_configs" / name).write_text("{}")
            script = TRIGGER_STUBS + self.functions + "\n" + body + "\n"
            return subprocess.run(
                [shutil.which("sh"), "-c", script],
                env=env, capture_output=True, text=True, timeout=10,
            )

    def match(self, iface, rules, **env):
        result = self.run_shell('trigger_match_for_iface "$IFACE"', rules=rules, trigger="{}", IFACE=iface, **env)
        return result.stdout.strip() if result.returncode == 0 else None

    def allows(self, iface, **kwargs):
        rules = kwargs.pop("rules", None)
        trigger = kwargs.pop("trigger", "{}")
        result = self.run_shell('network_mode_allows_interface "$IFACE"', rules=rules, trigger=trigger, IFACE=iface, **kwargs)
        return result.returncode == 0

    RULES = [
        "home|1|auto|" + b64("Nhà Tôi 5G") + "," + b64("Office") + "|start|home.json|abc",
        "sim2|2|4|*|start|sim2.json|def",
        "cafe|1|auto|" + b64("Cafe") + "|stop|-|",
        "any|0|auto|*|start|-|",
    ]

    def test_ssid_rule_selects_its_own_config(self):
        self.assertEqual(self.match("wlan0", self.RULES, WIFI_SSID="Nhà Tôi 5G"), "home|1|start|home.json")
        self.assertEqual(self.match("wlan0", self.RULES, WIFI_SSID="Office"), "home|1|start|home.json")

    def test_first_matching_rule_wins(self):
        self.assertEqual(self.match("wlan0", self.RULES, WIFI_SSID="Cafe"), "cafe|1|stop|-")
        self.assertEqual(self.match("wlan0", self.RULES, WIFI_SSID="Elsewhere"), "any|0|start|-")

    def test_sim_rule_matches_only_that_subscription(self):
        self.assertEqual(self.match("rmnet_data1", self.RULES), "sim2|2|start|sim2.json")
        self.assertEqual(self.match("rmnet_data2", self.RULES), "any|0|start|-")

    def test_wifi_rule_never_matches_mobile_data(self):
        rules = ["wifi|1|auto|*|start|-|"]
        self.assertIsNone(self.match("rmnet_data1", rules))
        self.assertEqual(self.match("eth0", rules), "wifi|1|start|-")

    def test_unknown_ssid_does_not_match_ssid_rule(self):
        self.assertIsNone(self.match("wlan0", self.RULES[:1], WIFI_SSID=""))

    def test_stop_rule_or_no_match_blocks_the_engine(self):
        self.assertFalse(self.allows("wlan0", rules=self.RULES, WIFI_SSID="Cafe"))
        self.assertFalse(self.allows("rmnet_data2", rules=self.RULES[:3]))
        self.assertTrue(self.allows("rmnet_data1", rules=self.RULES))

    def test_malformed_rule_lines_are_ignored(self):
        rules = ["../evil|0|auto|*|start|-|", "", "# comment", "ok|0|auto|*|start|-|"]
        self.assertEqual(self.match("wlan0", rules), "ok|0|start|-")

    def test_manual_start_overrides_trigger_on_current_iface(self):
        rules = ["m1|2|1|*|start|m1.json|"]
        self.assertFalse(self.allows("wlan0", rules=rules))
        r = self.run_shell(
            'printf wlan0 > "$MANUAL_START_FLAG"; network_mode_allows_interface wlan0 && echo Y || echo N; '
            'network_mode_allows_interface rmnet_data1 && echo Y || echo N',
            rules=rules,
            trigger="{}",
        )
        self.assertEqual(r.stdout.strip().splitlines(), ["Y", "N"])

    def test_464xlat_mobile_iface_recognized(self):
        rules = ["m1|2|4|*|start|m1.json|"]
        r = self.run_shell(
            'is_mobile_data_iface v4-rmnet_data1 && echo Y || echo N',
            rules=rules,
            trigger="{}",
        )
        self.assertEqual(r.stdout.strip(), "Y")

    def test_mobile_iface_sub_id_parses_android16_dump(self):
        dump = (
            "1700000000\n"
            "Active default network: 120\n"
            "  NetworkAgentInfo{network{101} lp{{InterfaceName: rmnet_data1 }} "
            "nc{[ Specifier: <TelephonyNetworkSpecifier [mSubId = 1]> SubscriptionIds: {1} ]}}\n"
            "  NetworkAgentInfo{network{120}\n"
            "    lp{{InterfaceName: rmnet_data4 LinkAddresses: [ 10.0.0.2/30 ]}}\n"
            "    nc{[ Transports: CELLULAR SubscriptionIds: {4} ]}}\n"
        )
        fn = _service_function(SERVICE_SOURCE, "mobile_iface_sub_id")
        with tempfile.TemporaryDirectory() as d:
            df = Path(d) / "conn.dump"
            df.write_text(dump)
            script = (
                'connectivity_dump_file() { printf "%s\\n" "' + str(df) + '"; }\n'
                + fn + '\n'
                + 'mobile_iface_sub_id rmnet_data4\n'
                + 'mobile_iface_sub_id rmnet_data1\n'
            )
            res = subprocess.run([shutil.which("sh"), "-c", script], capture_output=True, text=True, timeout=5)
            self.assertEqual(res.stdout.strip().splitlines(), ["4", "1"])

    def test_active_interface_dns_v4_extracts_carrier_dns(self):
        dump = (
            "1700000000\n"
            "Active default network: 132\n"
            "  NetworkAgentInfo{network{101} lp{{InterfaceName: rmnet_data1 "
            "DnsAddresses: [ /116.98.212.54,/203.113.131.5 ] }}}\n"
            "  NetworkAgentInfo{network{132} lp{{InterfaceName: rmnet_data5 "
            "DnsAddresses: [ /2001:ee0:1880:3::fffb,/10.149.204.130,/10.149.204.128 ] }}}\n"
        )
        fn = _service_function(SERVICE_SOURCE, "active_interface_dns_v4")
        with tempfile.TemporaryDirectory() as d:
            df = Path(d) / "conn.dump"
            df.write_text(dump)
            script = (
                'connectivity_dump_file() { printf "%s\\n" "' + str(df) + '"; }\n'
                + fn + '\n'
                + 'active_interface_dns_v4 rmnet_data5\n'
            )
            res = subprocess.run([shutil.which("sh"), "-c", script], capture_output=True, text=True, timeout=5)
            self.assertEqual(res.stdout.strip(), "10.149.204.130")

    def test_disabled_trigger_does_not_restrict_manual_network(self):
        self.assertTrue(self.allows("wlan0", rules=["m|2|4|*|start|-|"], TRIGGER_ENABLED="false"))

    def test_legacy_trigger_file_without_rules(self):
        self.assertTrue(self.allows("rmnet_data1", TRIGGER_MODE="2", TRIGGER_SUB="4"))
        self.assertFalse(self.allows("rmnet_data2", TRIGGER_MODE="2", TRIGGER_SUB="4"))
        self.assertFalse(self.allows("wlan0", TRIGGER_MODE="2"))

    def test_legacy_settings_without_trigger_file(self):
        self.assertFalse(self.allows("wlan0", trigger=None, NETWORK_MODE="2"))
        self.assertTrue(self.allows("rmnet_data2", trigger=None, NETWORK_MODE="2"))
        self.assertFalse(self.allows("rmnet_data2", trigger=None, NETWORK_MODE="1"))

    def test_missing_or_unsafe_rule_config_falls_back_to_dashboard(self):
        body = 'trigger_config_file home.json; trigger_config_file gone.json; trigger_config_file ../x; trigger_config_file -'
        result = self.run_shell(body, configs=("home.json",))
        lines = [Path(line).name for line in result.stdout.split()]
        self.assertEqual(lines, ["home.json", "config.v2.json", "config.v2.json", "config.v2.json"])
        self.assertIn("trigger_configs", result.stdout.split()[0])

    def test_routing_mode_follows_running_rule(self):
        body = 'printf "home|1|/x\\n" > "$ENGINE_TARGET_FILE"; effective_network_mode'
        result = self.run_shell(body, rules=self.RULES, trigger="{}")
        self.assertEqual(result.stdout.strip(), "1")
        result = self.run_shell("effective_network_mode", rules=self.RULES, trigger="{}", TRIGGER_ENABLED="false")
        self.assertEqual(result.stdout.strip(), "0")


class ProxyTargetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.function = _service_function(SERVICE_SOURCE, "proxy_target_from_config")

    def target(self, config_text):
        with tempfile.TemporaryDirectory() as data_dir:
            cfg = Path(data_dir) / "config.json"
            cfg.write_text(config_text)
            script = self.function + '\nproxy_target_from_config "$CFG"\n'
            env = dict(os.environ, CFG=str(cfg), DATADIR=data_dir, CONFIG_NAME="x")
            result = subprocess.run([shutil.which("sh"), "-c", script], env=env,
                                    capture_output=True, text=True, timeout=5)
            return result.stdout.strip()

    CONFIG = {
        "dns": {"servers": [{"address": "8.8.8.8"}, "localhost"]},
        "inbounds": [{"listen": "127.17.1.3", "port": 808}],
        "outbounds": [
            {"tag": "plain", "settings": {"address": "127.18.0.1"}},
            {"tag": "proxy", "settings": {"vnext": [{"address": "proxy.example.com", "port": 443}]}},
            {"tag": "direct", "protocol": "freedom"},
        ],
    }

    def test_dns_servers_are_not_mistaken_for_the_proxy(self):
        import json
        self.assertEqual(self.target(json.dumps(self.CONFIG, indent=2)), "proxy.example.com")

    def test_flat_outbound_settings(self):
        import json
        flat_cfg = {
            "dns": {"servers": [{"address": "1.1.1.1"}]},
            "outbounds": [
                {"tag": "proxy", "protocol": "vless", "settings": {"address": "flat.example.net", "port": 443, "id": "u"}},
                {"tag": "direct", "protocol": "freedom"},
            ],
        }
        self.assertEqual(self.target(json.dumps(flat_cfg, indent=2)), "flat.example.net")

    def test_minified_config(self):
        import json
        self.assertEqual(self.target(json.dumps(self.CONFIG)), "proxy.example.com")

    def test_direct_only_config_has_no_target(self):
        self.assertEqual(self.target('{"outbounds":[{"protocol":"freedom"}]}'), "")


class SettingsDecodeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = (Path(__file__).resolve().parents[2] / "service.sh").read_text()

        def function(name):
            start = source.index(name + "() {\n")
            end = source.index("\n}", start) + len("\n}")
            return source[start:end]

        cls.decoder = function("decode_json_file")
        cls.query = function("query_json_file")

    def query_mode(self, payload, storage="base64"):
        encoded = payload.encode()
        if storage == "base64":
            encoded = base64.b64encode(encoded)
        elif storage == "double-base64":
            encoded = base64.b64encode(base64.b64encode(encoded))
        elif storage != "plain":
            raise ValueError(storage)
        with tempfile.TemporaryDirectory() as data_dir:
            Path(data_dir, "settings.base64").write_bytes(encoded)
            script = (
                "DATADIR=" + shlex.quote(data_dir) + "\n"
                + self.decoder + "\n"
                + self.query + "\n"
                + "query_json_file \"$DATADIR/settings.base64\" networkMode\n"
            )
            result = subprocess.run(
                [shutil.which("sh"), "-c", script],
                capture_output=True,
                text=True,
                timeout=5,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout.strip()

    def test_plain_json_settings_are_read(self):
        self.assertEqual(self.query_mode('{"networkMode":2}', storage="plain"), "2")

    def test_legacy_base64_settings_are_read(self):
        self.assertEqual(self.query_mode('{"networkMode":2}'), "2")

    def test_legacy_double_encoded_settings_are_read(self):
        self.assertEqual(self.query_mode('{"networkMode":2}', storage="double-base64"), "2")


if __name__ == "__main__":
    unittest.main()
