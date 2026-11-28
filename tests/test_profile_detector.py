# tests/test_profile_detector.py — Fake Profile Detection (CAI + graph pruning).

import unittest

from tools.profile_detector import (
    FAKE_CONFIDENCE_THRESHOLD,
    analyze_profile_authenticity,
)


class TestProfileDetectorShape(unittest.TestCase):
    def test_empty_profile_has_required_shape(self):
        result = analyze_profile_authenticity({})
        self.assertEqual(set(result), {"is_fake", "confidence", "reasons"})
        self.assertIs(result["is_fake"], False)
        self.assertEqual(result["confidence"], 0)
        self.assertTrue(result["reasons"])
        self.assertIsInstance(result["reasons"], list)

    def test_confidence_is_bounded_int(self):
        result = analyze_profile_authenticity({
            "bio": "x" * 100,
            "followers": 10,
            "following": 10,
            "posts": 10,
            "creation_date": "2015-01-01",
            "has_avatar": True,
        })
        self.assertIsInstance(result["confidence"], int)
        self.assertGreaterEqual(result["confidence"], 0)
        self.assertLessEqual(result["confidence"], 100)


class TestProfileDetectorVerdicts(unittest.TestCase):
    def test_classic_fake_profile_is_flagged(self):
        result = analyze_profile_authenticity({
            "bio": "",
            "followers": 50000,
            "following": 4000,
            "posts": 0,
            "creation_date": "2026-11-01",
            "has_avatar": False,
        })
        self.assertTrue(result["is_fake"])
        self.assertGreater(result["confidence"], FAKE_CONFIDENCE_THRESHOLD)
        self.assertTrue(any("пост" in reason.lower() for reason in result["reasons"]))

    def test_audience_without_content_is_flagged_by_cai(self):
        result = analyze_profile_authenticity({
            "bio": "",
            "followers": 10000,
            "posts": 0,
            "creation_date": "2025-01-01",
            "has_avatar": False,
        })
        self.assertTrue(result["is_fake"])
        self.assertGreater(result["confidence"], FAKE_CONFIDENCE_THRESHOLD)

    def test_long_history_profile_is_not_flagged(self):
        result = analyze_profile_authenticity({
            "bio": "Data scientist and runner. Writing about ML and books.",
            "followers": 2400,
            "following": 300,
            "posts": 3200,
            "creation_date": "2014-03-01",
            "has_avatar": True,
            "verified": True,
        })
        self.assertFalse(result["is_fake"])
        self.assertLess(result["confidence"], FAKE_CONFIDENCE_THRESHOLD)

    def test_nested_site_data_is_supported(self):
        result = analyze_profile_authenticity({
            "site": "TikTok",
            "data": {
                "bio": "",
                "follower_count": "1,2K",
                "following_count": "3000",
                "statuses_count": "0",
                "created_at": "2026-11-20T00:00:00Z",
                "avatar_url": "https://example.com/default.png",
            },
        })
        self.assertTrue(result["is_fake"])
        self.assertGreater(result["confidence"], FAKE_CONFIDENCE_THRESHOLD)

    def test_english_reasons(self):
        result = analyze_profile_authenticity({
            "followers": 10000,
            "posts": 0,
            "bio": "",
            "has_avatar": False,
        }, lang="en")
        self.assertTrue(any("CAI" in reason or "posts" in reason for reason in result["reasons"]))


class TestGraphPruning(unittest.TestCase):
    def test_star_graph_collapses_after_pruning(self):
        edges = [["ego", f"leaf{i}"] for i in range(20)]
        result = analyze_profile_authenticity({
            "bio": "hello",
            "followers": 1000,
            "posts": 50,
            "edges": edges,
        })
        self.assertTrue(any("pruning" in reason.lower() for reason in result["reasons"]))
        self.assertTrue(result["is_fake"])

    def test_dense_graph_is_not_flagged_by_graph_alone(self):
        names = [f"n{i}" for i in range(8)]
        edges = []
        for i, name in enumerate(names):
            for other in names[i + 1:]:
                edges.append([name, other])
        result = analyze_profile_authenticity({
            "bio": "hello",
            "followers": 1000,
            "posts": 50,
            "edges": edges,
        })
        self.assertFalse(any("pruning" in reason.lower() for reason in result["reasons"]))


if __name__ == "__main__":
    unittest.main()
