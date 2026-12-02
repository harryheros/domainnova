"""v3.9.4: seed_offshore.txt keeps PRC companies' overseas products out of
every region list.

Asked as a mainland client, some of these products answer from mainland
servers: wetv.vip (WeTV, Tencent Video's international edition) resolves to
Tencent Cloud addresses in China Telecom's range, and iq.com (iQIYI's
international edition) to a mainland data center. The DNS check alone puts
them in CN. seed_offshore.txt lists such domains, but up to 3.9.3 only the
discovery agents and the manual validation read it: the build never did, so
aliexpress.com, listed there and in extended.txt, was published in CN.
"""
import inspect
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import build_domains as bd
import build_quality_report as qr
import validate_manual_sources as vms

MANUAL = Path(__file__).resolve().parents[1] / "manual"


def row(domain, source, bucket="CN", score=60):
    return bd.DomainRecord(
        domain=domain, dns_cn=1, dns_cn_count=1, dns_total=1, registrar_cn=0,
        registrant_cn=0, cn_tld=0, score=score, resolved_ips="14.22.33.40",
        matched_cidr="", source=source, updated="2026-12-02", bucket=bucket)


OFFSHORE = frozenset({"wetv.vip", "iq.com", "aliexpress.com"})


class Filter(unittest.TestCase):

    def test_offshore_domains_and_their_subdomains_are_not_published(self):
        rows = [row("wetv.vip", "discovery"), row("aliexpress.com", "extended"),
                row("m.iq.com", "extended"), row("qq.com", "extended")]
        demoted = bd.apply_offshore_filter(rows, OFFSHORE)
        self.assertEqual(demoted, ["aliexpress.com", "m.iq.com", "wetv.vip"])
        self.assertEqual([r.score for r in rows], [0, 0, 0, 60])

    def test_whole_labels_only(self):
        rows = [row("notiq.com", "discovery"), row("iq.com.cn", "discovery")]
        self.assertEqual(bd.apply_offshore_filter(rows, OFFSHORE), [])
        self.assertEqual([r.score for r in rows], [60, 60])

    def test_seeds_are_left_to_validation(self):
        rows = [row("iq.com", "seed_cn", score=100)]
        self.assertEqual(bd.apply_offshore_filter(rows, OFFSHORE), [])
        self.assertEqual(rows[0].score, 100)

    def test_rows_below_the_threshold_are_not_reported(self):
        rows = [row("wetv.vip", "discovery", score=20)]
        self.assertEqual(bd.apply_offshore_filter(rows, OFFSHORE), [])
        self.assertEqual(rows[0].score, 0)

    def test_a_demoted_discovery_domain_is_not_promoted(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            manual = root / "sources" / "manual"
            manual.mkdir(parents=True)
            (manual / "discovery.txt").write_text("wetv.vip\n", encoding="utf-8")
            (manual / "extended.txt").write_text("", encoding="utf-8")
            stats = {"hit_counts": {"wetv.vip": bd.PROMOTE_AFTER_PASSES - 1}}
            rows = [row("wetv.vip", "discovery")]
            bd.apply_offshore_filter(rows, {"wetv.vip"})
            with patch.object(bd, "load_discovery_stats", return_value=stats), \
                 patch.object(bd, "save_discovery_stats"):
                _, promoted = bd.manage_discovery_lifecycle(root, rows, week="2026-W49")
            self.assertEqual(promoted, [])
            self.assertNotIn("wetv.vip", (manual / "extended.txt").read_text(encoding="utf-8"))

    def test_build_applies_it_before_the_lifecycle_and_dist(self):
        src = inspect.getsource(bd.build)
        self.assertIn('"seed_offshore.txt"', src)
        f = src.index("apply_offshore_filter(")
        self.assertLess(f, src.index("manage_discovery_lifecycle("))
        self.assertLess(f, src.index("write_dist_buckets("))
        self.assertIn('"offshore"', src)


class Validation(unittest.TestCase):
    def run_validation(self, files):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            paths = {}
            for name, text in files.items():
                p = root / f"{name}.txt"
                p.write_text(text, encoding="utf-8")
                paths[name] = p
            core = {k: paths[k] for k in vms.CORE_FILES}
            regional = {k: paths[k] for k in vms.REGIONAL_FILES}
            with patch.object(vms, "CORE_FILES", core), \
                 patch.object(vms, "REGIONAL_FILES", regional), \
                 patch.object(vms, "OUT_JSON", root / "out.json"), \
                 patch("builtins.print"):
                try:
                    vms.main()
                    return 0, (root / "out.json").read_text(encoding="utf-8")
                except SystemExit as e:
                    return e.code, (root / "out.json").read_text(encoding="utf-8")

    def files(self, **over):
        base = {k: "" for k in [*vms.CORE_FILES, *vms.REGIONAL_FILES]}
        base["seed_offshore"] = "aliexpress.com\nwetv.vip\n"
        base.update(over)
        return base

    def test_extended_entry_on_the_offshore_list_fails(self):
        code, out = self.run_validation(self.files(extended="aliexpress.com\n"))
        self.assertEqual(code, 1)
        self.assertIn('"offshore_conflicts"', out)
        self.assertIn("aliexpress.com", out)

    def test_entries_under_an_offshore_domain_fail(self):
        for name in ("extended", "seed_cn", "seed_sg"):
            code, out = self.run_validation(self.files(**{name: "m.wetv.vip\n"}))
            self.assertEqual(code, 1, name)
            self.assertIn("m.wetv.vip", out)

    def test_clean_files_pass(self):
        code, _ = self.run_validation(self.files(extended="qq.com\nnotwetv.vip\n"))
        self.assertEqual(code, 0)


class QualityPage(unittest.TestCase):
    def test_held_back_domains_are_listed(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for rel, text in {
                "dist/domains_cn.txt": "# header\nseed.cn\n",
                "data/domains_metadata.csv": "domain,source,section,ecosystem,entity,category,origin,origin_detail\n"
                                             "seed.cn,seed_cn,,,,,manual,\n",
                "data/stats.json": json.dumps({"offshore": {"demoted": ["iq.com", "wetv.vip"]}}),
                "data/seed_health.json": json.dumps({"results": {}}),
                "sources/manual/removed.csv": "domain,origin,origin_detail,reason,removed\n",
            }.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, encoding="utf-8")
            page = qr.build(root)
        self.assertIn("## Overseas products of Chinese companies", page)
        self.assertIn("- Domains held back: 2 (`iq.com`, `wetv.vip`)", page)


class Data(unittest.TestCase):
    def test_overseas_editions_are_listed(self):
        offshore = set(bd.load_file_domains(MANUAL / "seed_offshore.txt"))
        for d in ("wetv.vip", "wetvinfo.com", "iq.com", "bilibili.tv", "aliexpress.com"):
            self.assertIn(d, offshore)

    def test_no_manual_entry_is_on_the_offshore_list(self):
        offshore = set(bd.load_file_domains(MANUAL / "seed_offshore.txt"))
        for f in sorted(MANUAL.glob("*.txt")):
            if f.name in ("seed_offshore.txt", "discovery.txt"):
                continue
            hits = [d for d in bd.load_file_domains(f) if bd.offshore_match(d, offshore)]
            self.assertEqual(hits, [], f.name)


if __name__ == "__main__":
    unittest.main()
