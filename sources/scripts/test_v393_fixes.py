"""v3.9.3: a region whose IPNova list did not load stops the build, and
robots.txt follows RFC 9309 when it cannot be read.

3.9.2 degraded a region whose list failed to download to an empty list and
built on: the region's non-seed domains scored 0 and were not published
(KR 886 -> about 162), and its discovery domains lost their promotion
streaks. CN.txt had no size floor of its own at all.
"""
import inspect
import ipaddress
import sys
import unittest
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "discovery_agents"))

import agent_link_crawl as lc
import build_domains as b


class Resp:
    def __init__(self, text="", status=200):
        self.text, self.status_code = text, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code))


def ipnova_list(n):
    return "# IPNova\n" + "\n".join(f"10.{i // 256}.{i % 256}.0/24" for i in range(n)) + "\n"


class OneRegionDown:
    """Every region list answers except KR.txt."""

    def get(self, url, timeout=None):
        if url.endswith("/KR.txt"):
            raise requests.ConnectionError("KR.txt unreachable")
        return Resp(ipnova_list(4000))


class RegionLists(unittest.TestCase):
    def full(self):
        net = [ipaddress.IPv4Network("10.0.0.0/24")]
        return {r: list(net) for r in b.REGION_ORDER}

    def test_missing_region_stops_the_build(self):
        regions = b.fetch_region_cidrs(OneRegionDown())
        self.assertEqual(regions["KR"], [])
        with self.assertRaises(RuntimeError) as cm:
            b.require_region_lists(regions)
        self.assertIn("KR", str(cm.exception))

    def test_all_regions_present(self):
        b.require_region_lists(self.full())  # no error

    def test_empty_cn_stops_the_build(self):
        regions = self.full()
        regions["CN"] = []
        with self.assertRaises(RuntimeError):
            b.require_region_lists(regions)

    def test_truncated_cn_list_refused(self):
        class Short:
            def get(self, url, timeout=None):
                return Resp(ipnova_list(50))
        with self.assertRaises(RuntimeError):
            b.fetch_cn_cidrs(Short())

    def test_full_cn_list_loads(self):
        class Full:
            def get(self, url, timeout=None):
                return Resp(ipnova_list(3500))
        self.assertEqual(len(b.fetch_cn_cidrs(Full())), 3500)

    def test_build_checks_before_anything_is_written(self):
        src = inspect.getsource(b.build)
        check = src.index("require_region_lists(region_cidrs_extra)")
        self.assertLess(src.index('region_cidrs_extra["CN"] = cn_networks'), check)
        for later in ("seed_health_check(", "process_domain", "manage_discovery_lifecycle(", "write_"):
            self.assertLess(check, src.index(later), later)


class Robots(unittest.TestCase):
    class Session:
        def __init__(self, answers):
            self.answers = answers  # scheme -> Resp or Exception

        def get(self, url, timeout=None, allow_redirects=True):
            a = self.answers[url.split(":", 1)[0]]
            if isinstance(a, Exception):
                raise a
            return a

    def allowed(self, https, http=None):
        return lc._allowed(self.Session({"https": https, "http": http or requests.ConnectionError()}), "site.example")

    def test_server_error_means_disallowed(self):
        self.assertFalse(self.allowed(Resp("", 503)))
        self.assertFalse(self.allowed(Resp("", 500)))

    def test_no_answer_at_all_means_disallowed(self):
        self.assertFalse(self.allowed(requests.ConnectionError(), requests.Timeout()))

    def test_missing_robots_means_allowed(self):
        self.assertTrue(self.allowed(Resp("", 404)))
        self.assertTrue(self.allowed(Resp("", 403)))

    def test_rules_are_followed(self):
        self.assertFalse(self.allowed(Resp("User-agent: *\nDisallow: /\n")))
        self.assertTrue(self.allowed(Resp("User-agent: *\nDisallow: /private\n")))

    def test_http_when_https_does_not_answer(self):
        self.assertTrue(self.allowed(requests.ConnectionError(), Resp("User-agent: *\nAllow: /\n")))
        self.assertFalse(self.allowed(requests.ConnectionError(), Resp("", 502)))


if __name__ == "__main__":
    unittest.main()
