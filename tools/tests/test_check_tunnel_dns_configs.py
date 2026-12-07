"""Офлайн-проверка сверки полей DNS-перехвата с json-тегами Xray."""

import importlib.util
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "tunnel_dns", Path(__file__).parents[1] / "check_tunnel_dns_configs.py"
)
tunnel_dns = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tunnel_dns)

CONFIG = {
    "dns": {"servers": ["tcp://1.1.1.1:53"], "queryStrategy": "UseIPv4", "tag": "t"},
    "outbounds": [
        {"tag": "proxy", "protocol": "vless", "settings": {"vnext": []}},
        {
            "tag": "dns-out",
            "protocol": "dns",
            "settings": {"rewriteNetwork": "tcp", "rules": [{"qType": "1,28"}]},
            "streamSettings": {"sockopt": {"dialerProxy": "proxy"}},
        },
    ],
}


class TunnelDnsKeysTests(unittest.TestCase):
    def test_collects_dns_section_and_dns_outbound_keys_only(self) -> None:
        self.assertEqual(
            tunnel_dns.xray_dns_keys(CONFIG),
            {
                "servers",
                "queryStrategy",
                "tag",
                "protocol",
                "settings",
                "rewriteNetwork",
                "rules",
                "qType",
                "streamSettings",
                "sockopt",
                "dialerProxy",
            },
        )

    def test_missing_or_duplicate_dns_outbound_is_rejected(self) -> None:
        for outbounds in ([], [CONFIG["outbounds"][1]] * 2):
            with self.assertRaises(tunnel_dns.CheckError):
                tunnel_dns.xray_dns_keys({**CONFIG, "outbounds": outbounds})

    def test_json_tags_ignore_tests_and_options(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            conf = source / "infra" / "conf"
            conf.mkdir(parents=True)
            (conf / "dns_proxy.go").write_text(
                'type C struct {\n\tA string `json:"rewriteNetwork"`\n'
                '\tB uint32 `json:"rewritePort,omitempty"`\n}\n'
            )
            (conf / "dns_proxy_test.go").write_text('X `json:"nonIPQuery"`\n')
            self.assertEqual(
                tunnel_dns.xray_json_tags(source), {"rewriteNetwork", "rewritePort"}
            )

    def test_source_without_tags_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(tunnel_dns.CheckError):
                tunnel_dns.xray_json_tags(Path(directory))


if __name__ == "__main__":
    unittest.main()
