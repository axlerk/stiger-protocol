# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Pavel Khudiakov
"""Tests for stiger_sim.py. Run: python test_stiger_sim.py [path/to/test-vectors]

The cost hashes below are SHA-256 of the float32 costs (eligible pixels, row-major)
that the app's HILLCost.swift (engine/Sources/StigerEngine/ since 2026-12-10)
computes on each test-vector PNG, from a native `swiftc -O` build of that file
(2026-12-09). Matching them means the
simulator picks its changes from the same cost map as the app. The two
antialiased-edge hashes (2026-12-12) were computed here and equal the engine
package's HILLCost on the same PNGs (VectorTests.test_costMaps_matchThePinnedHashes).
"""

import hashlib
import sys
import unittest
from pathlib import Path

import numpy as np
from PIL import Image

import stiger_sim as M
from stiger_transport import permutation, syndrome

VECTORS = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2] / "test-vectors"

APP_COST_SHA256 = {
    "open-antialiased-edge": "3c3326f18b6c2fba5fb7307ae28f3b4d8c0634a454ac4f9bf7814dcb9b6b633a",
    "open-hello": "df60596395fcf4c8032ff364191e6827a725b71a06fef6187e4f1433fdcd3cf5",
    "open-textured": "51f20142139551edde07c6e052d16e42268f6c1949981d996b786ac40964c455",
    "stealth-antialiased-edge": "cc5d8e9fc7211ad9c0db60f4d8b8044607630d31639ef7747f586dbf7baf3b5b",
    "stealth-hello": "ec37c61025f60570866846aab8d72611a1a8b403fd5ed37efd1b0c81b52f01a3",
    "stealth-long-message": "1ff55554edcb4c4f9c7f13f0237a7c02c7620db77e723eaafc8d200cd9a3abbc",
    "stealth-textured": "caaf73d490d4823f39a4f0b4240543b227f1c1572c2afa79e7fdd22ead4dfbb3",
    "stealth-with-transparent-border": "91c3693c429ab13578c19ba9f28fde7714b3a08e6eb80f9e24a033b53023ba65",
}


def load(name: str) -> np.ndarray:
    return np.asarray(Image.open(VECTORS / f"{name}.png").convert("RGBA"))


class AppCost(unittest.TestCase):
    def test_cost_map_equals_the_apps_byte_for_byte(self):
        for name, want in APP_COST_SHA256.items():
            a = load(name)
            got = M.app_hill_cost(a)[a[..., 3] == 255].astype(np.float32).tobytes()
            self.assertEqual(hashlib.sha256(got).hexdigest(), want, name)


class Simulate(unittest.TestCase):
    # 256x256 with a transparent border: eligible and non-eligible pixels both present.
    name = "stealth-with-transparent-border"

    def test_changes_only_opaque_blue_by_one_and_the_syndrome_holds(self):
        cover = load(self.name)
        stego, info = M.simulate(cover, seed=11)
        diff = stego.astype(int) - cover.astype(int)
        eligible = cover[..., 3] == 255
        self.assertFalse(diff[..., [0, 1, 3]].any(), "red, green or alpha changed")
        self.assertFalse(diff[~eligible].any(), "a non-eligible pixel changed")
        self.assertTrue(set(np.unique(diff[..., 2])) <= {-1, 0, 1})
        self.assertEqual(int((diff[..., 2] != 0).sum()), info["changed_count"])
        self.assertTrue(np.array_equal(diff[..., 2] != 0, info["changed"]))
        n = int(eligible.sum())
        self.assertEqual(info["eligible"], n)
        self.assertEqual(info["stream_bits"], 8 * min(2100, n // 8))

    def test_the_stream_is_recoverable_with_the_seeded_walk(self):
        # Rebuild the stream and key from the seed, the way simulate() draws them.
        cover = load(self.name)
        stego, info = M.simulate(cover, seed=5, check=False)
        rng = np.random.default_rng(5)
        stream = rng.bytes(info["stream_bits"] // 8)
        key = rng.bytes(32)
        n = info["eligible"]
        pi = permutation(key, n)
        lsb = (stego[..., 2][stego[..., 3] == 255] & 1).tolist()
        got = syndrome(lambda t: lsb[pi[t]], n, info["stream_bits"])
        self.assertEqual(bytes(np.packbits(np.asarray(got, np.uint8))), stream)

    def test_seed_is_reproducible(self):
        cover = load(self.name)
        a, _ = M.simulate(cover, seed=1)
        b, _ = M.simulate(cover, seed=1)
        c, _ = M.simulate(cover, seed=2)
        self.assertTrue(np.array_equal(a, b))
        self.assertFalse(np.array_equal(a, c))

    def test_research_rate(self):
        cover = load(self.name)
        _, info = M.simulate(cover, rate=0.25, seed=3)
        self.assertEqual(info["stream_bits"], 8 * round(0.25 * info["eligible"] / 8))
        with self.assertRaises(ValueError):
            M.simulate(cover, rate=0.001, seed=3)     # wider than 256 columns
        with self.assertRaises(ValueError):
            M.simulate(cover, rate=1.5, seed=3)

    def test_rgb_cover_is_fully_opaque_and_stays_rgb(self):
        cover = load("stealth-hello")[..., :3].copy()
        stego, info = M.simulate(cover, seed=4)
        self.assertEqual(stego.shape, cover.shape)
        self.assertEqual(info["eligible"], cover.shape[0] * cover.shape[1])

    def test_aletheia_style_entry_points(self):
        path = str(VECTORS / f"{self.name}.png")
        np.random.seed(0)
        x = M.stiger_app(path, 0.40)
        cover = load(self.name)
        self.assertEqual(x.shape, cover.shape)
        self.assertEqual(x.dtype, np.uint8)
        n = int((cover[..., 3] == 255).sum())
        self.assertLessEqual(int((x != cover).any(axis=2).sum()), 8 * min(2100, n // 8))


if __name__ == "__main__":
    unittest.main(argv=sys.argv[:1])
