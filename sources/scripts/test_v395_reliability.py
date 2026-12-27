"""
v3.9.5: the finished files are read back, and a .cn name that no longer
exists is removed.

  - from 2026-11-19 (origin_detail: %.gov.cn) to 3.9.4 the published
    domains_metadata.yaml could not be parsed;
  - a .cn name scores 60 without any answer. Its row was kept as if it had
    been placed, which reset the dead-domain streak every week, and counted
    as a pass, which promoted it: it was published for good.
"""
import datetime as dt
import inspect
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import build_domains as bd  # noqa: E402
import build_metadata as meta  # noqa: E402
import build_quality_report as qr  # noqa: E402
import check_outputs as check  # noqa: E402

REPO = HERE.parents[1]


def entry(**over):
    base = dict(domain="a.cn", source="extended", section="Unsectioned", ecosystem="unknown",
                entity="Unknown", category="uncategorized", origin="ct-logs", origin_detail="")
    return meta.DomainMeta(**{**base, **over})


class Yaml(unittest.TestCase):
    VALUES = ["%.gov.cn", "", "no", "null", "~", "123", "1.5", "1e5", "2026-12-26", "12:30:45", "- a", "a: b",
              "a #b", "[x]", "{x}", "&a", "*a", "!t", "|", ">", "@a", "`a", "'a'", 'a"b', "a\\b", "a\nb\tc", " a ",
              "中文", "😀", "a\u2028b\x85c\x7f", "\ufeff"]

    def test_every_value_reads_back_as_itself(self):
        for v in self.VALUES:
            with self.subTest(value=v):
                rows = yaml.safe_load(meta.entries_to_yaml([entry(section=v, origin_detail=v)]))
                self.assertEqual((rows[0]["section"], rows[0]["origin_detail"]), (v, v))

    def test_no_entries_is_an_empty_list(self):
        self.assertEqual(yaml.safe_load(meta.entries_to_yaml([])), [])


class Week:
    """Weekly builds of one small repository, with a stubbed resolver."""

    def __init__(self, case, extended="", discovery="", exists=()):
        self.root = Path(tempfile.mkdtemp())
        case.addCleanup(shutil.rmtree, self.root)
        self.manual = self.root / "sources" / "manual"
        self.manual.mkdir(parents=True)
        (self.manual / "seed_hk.txt").write_text("seed.hk\n", encoding="utf-8")
        (self.manual / "extended.txt").write_text(extended, encoding="utf-8")
        (self.manual / "discovery.txt").write_text(discovery, encoding="utf-8")
        self.answers, self.previous, self.day = {}, {}, dt.date(2026, 1, 5)
        self.lookup = bd.build_region_lookup({"CN": [bd.ipaddress.IPv4Network("1.0.0.0/16")]})
        for p in (patch.object(bd, "resolve_domain", lambda d, s: self.answers.get(d, [])),
                  patch.object(bd, "_query_ns_record", lambda d, s: d in exists),
                  patch.object(bd, "log")):
            p.start()
            case.addCleanup(p.stop)

    def run(self):
        rows = [bd.process_domain(d, s, None, self.lookup, self.day.isoformat(), self.previous)
                for d, s in bd.load_all_sources(self.root)]
        bd.manage_discovery_lifecycle(self.root, rows, week=bd.iso_week(self.day))
        bd.detect_dead_domains(self.root, rows, None)
        bd.drop_unlisted(self.root, rows)
        bd.write_dist_buckets(self.root / "dist", rows)
        self.previous = {r.domain: r for r in rows}
        self.day += dt.timedelta(days=7)
        self.rows = rows
        return check.names((self.root / "dist" / "domains_cn.txt").read_text(encoding="utf-8"))

    def listed(self, name):
        return bd.load_file_domains(self.manual / name)


class CnWithoutAnswer(unittest.TestCase):
    def test_a_name_that_does_not_exist_is_removed(self):
        for name in ("extended.txt", "discovery.txt"):
            with self.subTest(file=name):
                w = Week(self, **{name.split(".")[0]: "gone-name.cn\n"})
                published = [bool(w.run()) for _ in range(bd.DEAD_STREAK_THRESHOLD)]
                # gone from the list in the very build that removes it
                self.assertEqual(published, [True] * (bd.DEAD_STREAK_THRESHOLD - 1) + [False])
                self.assertEqual(w.listed("extended.txt") + w.listed("discovery.txt"), [])

    def test_a_placed_name_is_removed_after_its_28_days(self):
        w = Week(self, extended="was-here.cn\n")
        w.answers["was-here.cn"] = ["1.0.0.1"]
        w.run()
        w.answers.clear()
        for _ in range(bd.STICKY_MAX_DAYS // 7 + bd.DEAD_STREAK_THRESHOLD):
            w.run()
        self.assertEqual(w.listed("extended.txt"), [])

    def test_an_unreachable_name_that_exists_stays_published(self):
        w = Week(self, extended="far-away.cn\n", exists=("far-away.cn",))
        for _ in range(20):
            self.assertEqual(w.run(), ["far-away.cn"])
        self.assertEqual(w.listed("extended.txt"), ["far-away.cn"])

    def test_a_candidate_is_not_promoted_without_an_answer(self):
        w = Week(self, discovery="quiet-name.cn\n", exists=("quiet-name.cn",))
        for _ in range(bd.PROMOTE_AFTER_PASSES + 2):
            w.run()
        self.assertEqual(w.listed("extended.txt"), [])
        self.assertEqual(w.listed("discovery.txt"), ["quiet-name.cn"])

    def test_a_silent_week_neither_counts_nor_resets(self):
        w = Week(self, discovery="steady-name.cn\n")
        for i in range(bd.PROMOTE_AFTER_PASSES + 1):
            w.answers = {} if i == 1 else {"steady-name.cn": ["1.0.0.1"]}
            self.assertEqual(w.listed("extended.txt"), [])
            w.run()
        self.assertEqual(w.listed("extended.txt"), ["steady-name.cn"])

    def test_a_dns_outage_removes_nothing(self):
        w = Week(self, extended="site-a.cn\nsite-b.com\n")
        w.answers = {"site-a.cn": ["1.0.0.1"], "site-b.com": ["1.0.0.2"]}
        w.run()
        w.answers = {}
        for _ in range(3):
            self.assertEqual(w.run(), ["site-a.cn", "site-b.com"])


class Published(unittest.TestCase):
    def test_basis_counts_every_published_domain_once(self):
        w = Week(self, extended="a-dns.cn\nb-abroad.cn\nc-silent.cn\nd-kept.com\ne-abroad.com\n",
                 exists=("c-silent.cn",))
        w.answers = {"a-dns.cn": ["1.0.0.1"], "b-abroad.cn": ["9.9.9.9"], "d-kept.com": ["1.0.0.2"],
                     "e-abroad.com": ["9.9.9.9"]}
        w.run()
        del w.answers["d-kept.com"]
        w.run()
        self.assertEqual(bd.placement_basis(w.rows),
                         {"seed": 1, "dns": 1, "cn_tld": 1, "cn_tld_no_answer": 1, "kept": 1})

    def test_evicted_candidates_are_not_published(self):
        w = Week(self, discovery="oldest-name.cn\nnewest-name.cn\n")
        w.answers = {d: ["1.0.0.1"] for d in ("oldest-name.cn", "newest-name.cn")}
        with patch.object(bd, "DISCOVERY_MAX", 1):
            self.assertEqual(w.run(), ["newest-name.cn"])

    def test_build_drops_them_before_writing(self):
        src = inspect.getsource(bd.build)
        self.assertLess(src.index("detect_dead_domains("), src.index("drop_unlisted("))
        self.assertLess(src.index("drop_unlisted("), src.index("write_dist_buckets("))
        self.assertIn('"placement_basis"', src)


class QualityPage(unittest.TestCase):
    def page(self, stats, dist="kept.cn\n", rows="kept.cn,extended\n"):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        for d in ("data", "dist"):
            (root / d).mkdir()
        (root / "dist" / "domains_cn.txt").write_text(dist, encoding="utf-8")
        (root / "data" / "domains_metadata.csv").write_text("domain,source\n" + rows, encoding="utf-8")
        (root / "data" / "stats.json").write_text(json.dumps(stats), encoding="utf-8")
        return qr.build(root)

    def test_says_what_placements_rest_on(self):
        page = self.page({"placement_basis": {"seed": 6, "dns": 2, "cn_tld": 1, "cn_tld_no_answer": 0, "kept": 1}})
        self.assertNotIn("only on this build's DNS", page)
        self.assertIn("| Last placement kept, no answer in this build | 1 | 10.0% |", page)

    def test_a_build_without_the_counts_has_no_such_table(self):
        self.assertNotIn("rests on", self.page({"sticky_retained": 107}))

    def test_days_kept_are_the_builds(self):
        self.assertEqual(qr.KEPT_DAYS, bd.STICKY_MAX_DAYS)
        self.assertIn(f"up to {bd.STICKY_MAX_DAYS} days", (REPO / "README.md").read_text(encoding="utf-8"))
        self.assertIn(f"after {bd.DEAD_STREAK_THRESHOLD} builds",
                      (REPO / "docs" / "how-it-works.md").read_text(encoding="utf-8"))

    def test_a_domain_in_no_tier_is_named(self):
        page = self.page({}, dist="kept.cn\nlost.cn\n")
        self.assertIn("| CN | 2 | 0 | 1 | 0 |", page)
        self.assertIn("1 (`lost.cn`)", page)
        self.assertNotIn("in no tier", self.page({}))


class CheckOutputs(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.entries = [entry(domain=f"site{i:03}.cn", origin_detail="%.gov.cn") for i in range(100)]
        (self.root / "data").mkdir()
        (self.root / "dist").mkdir()
        rows = [meta.asdict(e) for e in self.entries]
        self.write("data/domains_metadata.json", json.dumps(rows))
        self.write("data/domains_metadata.yaml", meta.entries_to_yaml(self.entries))
        self.write("data/domains_metadata.csv", "\n".join([",".join(rows[0])] + [",".join(r.values()) for r in rows]))
        for r in check.REGIONS:
            self.write_list(r, [e.domain for e in self.entries] if r == "cn" else [])
        self.write_stats(100)

    def write(self, rel, text):
        (self.root / rel).write_text(text, encoding="utf-8")

    def write_list(self, region, domains):
        self.write(f"dist/domains_{region}.txt", f"# Count: {len(domains)}\n" + "".join(d + "\n" for d in domains))

    def write_stats(self, cn, **basis):
        self.write("data/stats.json", json.dumps({
            "buckets": {r: {"included": cn if r == "cn" else 0} for r in check.REGIONS},
            "placement_basis": basis}))

    def problems(self):
        found, known = check.check_metadata(self.root)
        return found + check.check_lists(self.root, known)

    def test_good_files_pass(self):
        self.assertEqual(self.problems(), [])

    def test_unreadable_yaml(self):
        self.write("data/domains_metadata.yaml", "---\n- domain:    site000.cn\n  origin_detail: %.gov.cn\n")
        self.assertIn("domains_metadata.yaml", self.problems()[0])

    def test_one_field_differs(self):
        path = self.root / "data" / "domains_metadata.csv"
        path.write_text(path.read_text().replace("site007.cn,extended", "site007.cn,discovery"))
        self.assertIn("domains_metadata.csv: row 8", self.problems()[0])

    def test_published_without_metadata(self):
        self.write_list("hk", ["lost.hk"])
        self.assertTrue(any("without a row in domains_metadata: lost.hk" in p for p in self.problems()))

    def test_published_in_two_regions(self):
        self.write_list("hk", ["site000.cn"])
        self.assertTrue(any("already in domains_cn.txt" in p for p in self.problems()))

    def test_counts_that_disagree(self):
        self.write_stats(99, seed=1)
        found = " ".join(self.problems())
        self.assertIn("counts 99 for CN, the list holds 100", found)
        self.assertIn("placement_basis adds up to 1", found)

    def test_a_missing_list(self):
        (self.root / "dist" / "domains_kr.txt").unlink()
        self.assertTrue(any("domains_kr.txt" in p for p in self.problems()))

    def test_shrink_against_the_last_commit(self):
        git = lambda *a: subprocess.run(["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@t",
                                         *a], check=True, capture_output=True)
        self.assertEqual(check.committed(self.root), {})  # no history: nothing to compare
        git("init", "-q")
        git("add", ".")
        git("commit", "-qm", "x")
        before = check.committed(self.root)
        self.assertEqual(before["cn"], 100)
        for size, stops in ((100, False), (81, False), (80, True), (0, True)):
            with self.subTest(size=size):
                self.write_list("cn", [e.domain for e in self.entries[:size]])
                self.assertEqual(bool(check.check_shrink(self.root, before)), stops)
        with patch.object(check, "ROOT", self.root), patch("builtins.print"):
            self.write_list("cn", [e.domain for e in self.entries[:50]])
            self.write_stats(50)
            self.assertEqual(check.main([]), 1)
            self.assertEqual(check.main(["--allow-shrink"]), 0)


class Repository(unittest.TestCase):
    def test_workflow_checks_before_the_commit(self):
        wf = (REPO / ".github" / "workflows" / "update.yml").read_text(encoding="utf-8")
        steps = [s.get("name") for s in yaml.safe_load(wf)["jobs"]["update"]["steps"]]
        i = steps.index("Check the finished files")
        self.assertLess(steps.index("Build quality page"), i)
        self.assertLess(i, steps.index("Commit and push if changed"))


if __name__ == "__main__":
    unittest.main()
