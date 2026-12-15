from __future__ import annotations

import os
import socket
import tempfile
import unittest
from unittest import mock

import purity

_import_data_dir = tempfile.TemporaryDirectory()
_original_data_dir = os.environ.get("VPNGATE_DATA_DIR")
os.environ["VPNGATE_DATA_DIR"] = _import_data_dir.name
try:
    import vpngate_manager as manager
finally:
    if _original_data_dir is None:
        os.environ.pop("VPNGATE_DATA_DIR", None)
    else:
        os.environ["VPNGATE_DATA_DIR"] = _original_data_dir


def node(**overrides):
    base = {
        "id": "n1",
        "ip": "203.0.113.10",
        "ip_type": "residential",
        "ip_type_confidence": "medium",
        "is_proxy": False,
        "is_hosting": False,
        "is_mobile": False,
        "sessions": 3,
        "speed": 100_000_000,
        "score": 800_000,
        "latency_ms": 80,
    }
    base.update(overrides)
    return base


class ScoreNodeTests(unittest.TestCase):
    def test_residential_medium_scores_good_or_pure(self):
        result = purity.score_node(node())
        # 50 + 22 residential + 10 few sessions + speed/score bonuses
        self.assertGreaterEqual(result["purity_score"], 85)
        self.assertEqual(result["purity_label"], "纯净")
        self.assertTrue(any("住宅" in r for r in result["purity_reasons"]))

    def test_confidence_levels(self):
        high = purity.score_node(node(ip_type_confidence="high", sessions=30, speed=0, score=0))
        medium = purity.score_node(node(ip_type_confidence="medium", sessions=30, speed=0, score=0))
        low = purity.score_node(node(ip_type_confidence="low", sessions=30, speed=0, score=0))
        self.assertGreater(high["purity_score"], medium["purity_score"])
        self.assertGreater(medium["purity_score"], low["purity_score"])

    def test_mobile_and_unknown(self):
        mobile = purity.score_node(node(ip_type="mobile", sessions=30, speed=0, score=0))
        unknown = purity.score_node(node(ip_type="unknown", sessions=30, speed=0, score=0))
        self.assertEqual(mobile["purity_score"], 70)
        self.assertEqual(unknown["purity_score"], 45)

    def test_hosting_proxy_clamps_to_zero(self):
        result = purity.score_node(
            node(ip_type="hosting", is_proxy=True, is_hosting=True, sessions=99, speed=0, score=0),
            dnsbl_hits=["zen.spamhaus.org", "bl.spamcop.net", "dnsbl.sorbs.net"],
            rdns="vps.example-hosting.com",
        )
        self.assertEqual(result["purity_score"], 0)
        self.assertEqual(result["purity_label"], "差")

    def test_sessions_tiers(self):
        few = purity.score_node(node(sessions=5, speed=0, score=0))["purity_score"]
        some = purity.score_node(node(sessions=20, speed=0, score=0))["purity_score"]
        many = purity.score_node(node(sessions=21, speed=0, score=0))["purity_score"]
        abused = purity.score_node(node(sessions=51, speed=0, score=0))["purity_score"]
        self.assertGreater(few, some)
        self.assertGreater(some, many)
        self.assertGreater(many, abused)

    def test_dnsbl_penalty_capped(self):
        clean = purity.score_node(node())["purity_score"]
        one = purity.score_node(node(), dnsbl_hits=["zen.spamhaus.org"])["purity_score"]
        three = purity.score_node(
            node(), dnsbl_hits=["zen.spamhaus.org", "bl.spamcop.net", "dnsbl.sorbs.net"]
        )["purity_score"]
        self.assertEqual(clean - one, 25)
        self.assertEqual(clean - three, 50)

    def test_rdns_features(self):
        residential = purity.score_node(node(sessions=30, speed=0, score=0), rdns="pool-123.dynamic.example.jp")
        hosting = purity.score_node(node(sessions=30, speed=0, score=0), rdns="server1.example-hosting.com")
        plain = purity.score_node(node(sessions=30, speed=0, score=0), rdns="host123.example.jp")
        self.assertEqual(residential["purity_score"] - plain["purity_score"], 5)
        self.assertEqual(plain["purity_score"] - hosting["purity_score"], 10)

    def test_label_boundaries(self):
        self.assertEqual(purity.purity_label(85), "纯净")
        self.assertEqual(purity.purity_label(84), "良好")
        self.assertEqual(purity.purity_label(70), "良好")
        self.assertEqual(purity.purity_label(69), "一般")
        self.assertEqual(purity.purity_label(50), "一般")
        self.assertEqual(purity.purity_label(49), "差")


class DnsblTests(unittest.TestCase):
    def test_mock_resolver_hit_and_miss(self):
        def resolver(name):
            if name.endswith("zen.spamhaus.org"):
                return "127.0.0.2"
            raise socket.gaierror("not listed")

        hits = purity.check_dnsbl("203.0.113.10", resolver=resolver, use_cache=False)
        self.assertEqual(hits, ["zen.spamhaus.org"])

    def test_resolver_failure_is_no_hit(self):
        def resolver(name):
            raise OSError("refused")

        self.assertEqual(purity.check_dnsbl("203.0.113.10", resolver=resolver, use_cache=False), [])

    def test_spamhaus_refusal_code_is_no_hit(self):
        # 127.255.255.254 = query refused (public resolver), not a listing.
        def resolver(name):
            return "127.255.255.254"

        self.assertEqual(purity.check_dnsbl("203.0.113.10", resolver=resolver, use_cache=False), [])

    def test_invalid_and_ipv6_ip(self):
        self.assertEqual(purity.check_dnsbl("not-an-ip", use_cache=False), [])
        self.assertEqual(purity.check_dnsbl("2001:db8::1", use_cache=False), [])
        self.assertIsNone(purity.reverse_dns("not-an-ip", use_cache=False))


class RankCandidatesTests(unittest.TestCase):
    def candidates(self):
        return [
            node(id="dirty-fast", purity_score=30, latency_ms=10),
            node(id="pure-slow", purity_score=92, latency_ms=200),
            node(id="good-fast", purity_score=75, latency_ms=30),
            node(id="unscored", purity_score=None, latency_ms=5),
            node(id="fair", purity_score=55, latency_ms=20),
        ]

    def test_purity_strategy_threshold_then_relax(self):
        ranked = purity.rank_candidates(self.candidates(), {"purity_min_score": 70, "purity_strategy": "purity"})
        self.assertEqual(
            [n["id"] for n in ranked],
            ["pure-slow", "good-fast", "fair", "dirty-fast", "unscored"],
        )

    def test_purity_strategy_no_qualifier_relaxes_to_fifty(self):
        ranked = purity.rank_candidates(
            [node(id="a", purity_score=55, latency_ms=100), node(id="b", purity_score=20, latency_ms=10)],
            {"purity_min_score": 90, "purity_strategy": "purity"},
        )
        self.assertEqual(ranked[0]["id"], "a")

    def test_speed_strategy_latency_first(self):
        ranked = purity.rank_candidates(self.candidates(), {"purity_strategy": "speed"})
        self.assertEqual(ranked[0]["id"], "unscored")

    def test_balanced_strategy(self):
        ranked = purity.rank_candidates(
            [
                node(id="pure-slow", purity_score=95, latency_ms=400, speed=1_000_000),
                node(id="good-fast", purity_score=80, latency_ms=20, speed=500_000_000),
                node(id="dirty-fast", purity_score=20, latency_ms=10, speed=500_000_000),
            ],
            {"purity_strategy": "balanced"},
        )
        self.assertEqual(ranked[0]["id"], "good-fast")
        self.assertEqual(ranked[-1]["id"], "dirty-fast")


class ExitPurityTests(unittest.TestCase):
    def test_exit_is_impure_conservative(self):
        self.assertTrue(purity.exit_is_impure({"ip_type": "hosting", "purity_score": 80}))
        self.assertTrue(purity.exit_is_impure({"ip_type": "residential", "is_proxy": True}))
        self.assertTrue(purity.exit_is_impure({"ip_type": "unknown", "purity_score": 39}))
        self.assertFalse(purity.exit_is_impure({"ip_type": "unknown", "purity_score": 45}))
        self.assertFalse(purity.exit_is_impure({"ip_type": "residential", "purity_score": 90}))
        self.assertFalse(purity.exit_is_impure({}))


class OriginTests(unittest.TestCase):
    def make_handler(self, headers):
        handler = object.__new__(manager.Handler)
        handler.headers = headers
        handler.client_address = ("198.51.100.9", 12345)
        return handler

    def test_external_https_proxy_origin_allowed(self):
        headers = {
            "Origin": "https://dl.example.com",
            "Host": "dl.example.com",
            "X-Forwarded-Proto": "https",
            "Sec-Fetch-Site": "same-origin",
        }
        with mock.patch.object(manager, "UI_TRUST_LOOPBACK_PROXY", True):
            self.assertTrue(self.make_handler(headers).request_origin_allowed())

    def test_https_origin_rejected_without_trust_flag(self):
        headers = {
            "Origin": "https://dl.example.com",
            "Host": "dl.example.com",
            "X-Forwarded-Proto": "https",
            "Sec-Fetch-Site": "same-origin",
        }
        with mock.patch.object(manager, "UI_TRUST_LOOPBACK_PROXY", False):
            self.assertFalse(self.make_handler(headers).request_origin_allowed())

    def test_cross_site_still_rejected(self):
        headers = {
            "Origin": "https://evil.example.com",
            "Host": "dl.example.com",
            "X-Forwarded-Proto": "https",
            "Sec-Fetch-Site": "cross-site",
        }
        with mock.patch.object(manager, "UI_TRUST_LOOPBACK_PROXY", True):
            self.assertFalse(self.make_handler(headers).request_origin_allowed())


if __name__ == "__main__":
    unittest.main()
