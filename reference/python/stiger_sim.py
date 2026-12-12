# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Pavel Khudiakov
"""Embedding simulator for steganalysis research: what a Stiger send does to a cover.

Every Stiger send, with a secret or without, changes the cover the same way: the
blue LSBs of the opaque pixels are made to carry a stream of S = min(2100, N // 8)
bytes as the syndrome of a syndrome-trellis code (`spec/lsb-layer.md` §4-§7), the
pixels to change are picked by HILL costs, and each change is +-1 on blue. The
stream is uniform random bytes in a plain send and ciphertext in a stealth send;
either way the changes depend on the cover, the stream size and the walk, not on
what the stream says. So this simulator embeds a random stream under a random walk
and needs no password or message.

What it reproduces exactly (checked by `test_stiger_sim.py`):
  - the eligible pixels (alpha == 255), the stream size and the walk (§3-§5);
  - the cost map: `app_hill_cost` is a float32 port of the app's
    `engine/Sources/StigerEngine/HILLCost.swift` (chessboard nearest-fill in
    the app's queue order, float32 arithmetic in the app's order); its output
    equals the Swift code's byte for byte on the test vectors;
  - the Viterbi search (`stiger_encode.stc_embed`, equal to the app's STC bit for
    bit on the same costs), so for one stream and walk the set of changed pixels is
    the app's set.
What it does not reproduce (see the README): the app's PNG container (chunks,
compression), and the premultiplied-alpha drawing pipeline, which can round the
colour of semi-transparent pixels (never carrier pixels).

Python:
    from stiger_sim import simulate
    stego, info = simulate(cover_uint8_array, seed=7)          # the app's rate
    stego, info = simulate(cover_uint8_array, rate=0.2, seed=7) # research rate

Aletheia-style (cover path, payload; returns the stego array):
    from stiger_sim import stiger
    X = stiger("cover.png", None)   # payload None or "app": the app's rate
    X = stiger_app("cover.png", 0.4)  # the app's rate whatever the payload

Batch:
    python stiger_sim.py covers/ stego/ --seed 1 [--rate 0.2] [--jobs 4]
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Optional

import numpy as np
from PIL import Image

import stiger_encode as E
from stiger_transport import permutation, stream_size, syndrome, unpack_bits

MAX_WIDTH = 256         # §6.1: no sub-matrix wider than 256 columns


# ---------------------------------------------------------------------------
# The app's cost map, float32, in the app's order of operations.
# ---------------------------------------------------------------------------


def _fill_nearest_chessboard(blue: np.ndarray, eligible: np.ndarray) -> np.ndarray:
    """Every non-eligible pixel takes the blue value of the eligible pixel that reaches
    it first in a multi-source breadth-first flood over the 8-neighbourhood, seeded
    with the eligible pixels in row-major order (HILLCost.swift, step 1)."""
    h, w = blue.shape
    out = blue.astype(np.float32).reshape(-1).copy()
    filled = eligible.reshape(-1).copy()
    if filled.all():
        return out.reshape(h, w)
    queue = deque(np.flatnonzero(filled).tolist())
    neigh = [(dy, dx) for dy in (-1, 0, 1) for dx in (-1, 0, 1) if dy or dx]
    while queue:
        p = queue.popleft()
        y, x = divmod(p, w)
        v = out[p]
        for dy, dx in neigh:
            ny, nx = y + dy, x + dx
            if 0 <= ny < h and 0 <= nx < w:
                q = ny * w + nx
                if not filled[q]:
                    filled[q] = True
                    out[q] = v
                    queue.append(q)
    return out.reshape(h, w)


def _box_mean(src: np.ndarray, r: int) -> np.ndarray:
    """(2r+1)^2 mean, reflect borders, horizontal pass then vertical, terms summed
    left to right in float32 as the Swift loop does."""
    k = np.float32(2 * r + 1)
    p = np.pad(src, ((0, 0), (r, r)), mode="symmetric")
    s = np.zeros_like(src)
    for d in range(2 * r + 1):
        s = s + p[:, d:d + src.shape[1]]
    tmp = s / k
    p = np.pad(tmp, ((r, r), (0, 0)), mode="symmetric")
    s = np.zeros_like(src)
    for d in range(2 * r + 1):
        s = s + p[d:d + src.shape[0], :]
    return s / k


def app_hill_cost(rgba: np.ndarray) -> np.ndarray:
    """The app's per-pixel cost (HxW float32); only eligible pixels' values are used."""
    blue = rgba[..., 2]
    eligible = rgba[..., 3] == 255
    b = _fill_nearest_chessboard(blue, eligible)
    p = np.pad(b, 1, mode="symmetric")                 # scipy "reflect" == numpy "symmetric"
    h, w = b.shape
    a = lambda dy, dx: p[1 + dy:1 + dy + h, 1 + dx:1 + dx + w]
    two, four = np.float32(2), np.float32(4)
    r = -a(-1, -1)                                     # the Swift expression, left to right
    r = r + two * a(-1, 0)
    r = r - a(-1, 1)
    r = r + two * a(0, -1)
    r = r - four * a(0, 0)
    r = r + two * a(0, 1)
    r = r - a(1, -1)
    r = r + two * a(1, 0)
    r = r - a(1, 1)
    rho = _box_mean(np.abs(r), 1)
    rho = np.float32(1) / (rho + np.float32(1e-10))
    return _box_mean(rho, 7)


# ---------------------------------------------------------------------------
# The simulator.
# ---------------------------------------------------------------------------


def _as_rgba(cover: np.ndarray) -> tuple[np.ndarray, bool]:
    if cover.dtype != np.uint8 or cover.ndim != 3 or cover.shape[2] not in (3, 4):
        raise ValueError("cover must be an 8-bit HxWx3 (RGB) or HxWx4 (RGBA) array")
    if cover.shape[2] == 4:
        return cover, True
    alpha = np.full(cover.shape[:2] + (1,), 255, np.uint8)
    return np.concatenate([cover, alpha], axis=2), False


def stream_bytes_for(n: int, rate: Optional[float]) -> int:
    """The app's stream size, or one set by `rate` (stream bits per eligible pixel)."""
    if rate is None:
        return stream_size(n)
    s = int(round(rate * n / 8))
    if s < 1 or 8 * s > n:
        raise ValueError(f"rate {rate} gives {8 * s} bits for {n} eligible pixels")
    if -(-n // (8 * s)) > MAX_WIDTH:
        raise ValueError(f"rate {rate} is below the code's minimum of about 1/{MAX_WIDTH} bit per pixel")
    return s


def simulate(cover: np.ndarray, rate: Optional[float] = None, seed: Optional[int] = None,
             check: bool = True) -> tuple[np.ndarray, dict]:
    """Embed a random stream into `cover` the way a Stiger send does.

    cover: uint8 HxWx3 or HxWx4. RGB counts as fully opaque. Returns an array of the
    same shape and an info dict (n eligible, stream bits, changed pixels, rate,
    change map as a bool HxW array under "changed").
    rate:  None for the app's rule, S = min(2100, N // 8) bytes; else stream bits per
           eligible pixel (the app never uses this; it exists for payload sweeps).
    seed:  makes stream, walk and +-1 signs reproducible; None draws from os.urandom.
    """
    rgba, had_alpha = _as_rgba(cover)
    h, w = rgba.shape[:2]
    rng = np.random.default_rng(seed if seed is not None else int.from_bytes(os.urandom(8), "big"))
    eligible = rgba[..., 3] == 255
    n = int(eligible.sum())
    if n < 8:
        raise ValueError("cover has fewer than 8 opaque pixels; the app sends no stream")
    s_bytes = stream_bytes_for(n, rate)
    m = 8 * s_bytes
    stream = rng.bytes(s_bytes)
    key = rng.bytes(32)

    pi = np.asarray(permutation(key, n))
    blue = rgba[..., 2]
    blue_el = blue[eligible]                                  # row-major, the app's order
    x_walk = (blue_el[pi] & 1).astype(np.uint8)
    rho_walk = app_hill_cost(rgba)[eligible][pi].astype(np.float64)
    y_walk = E.stc_embed(x_walk, rho_walk, np.asarray(unpack_bits(stream), np.uint8))
    flip = np.zeros(n, bool)
    flip[pi] = y_walk != x_walk

    # +-1 with a random sign; 0 only goes up, 255 only down (lsb-layer.md §2).
    v = blue_el.astype(np.int16)
    sign = rng.choice(np.array([-1, 1], np.int16), n)
    nv = v + np.where(flip, sign, 0)
    nv = np.where(nv < 0, 1, np.where(nv > 255, 254, nv)).astype(np.uint8)
    out = rgba.copy()
    out_blue = out[..., 2]
    out_blue[eligible] = nv

    if check:
        lsb = (nv[pi] & 1).tolist()
        got = syndrome(lambda t: lsb[t], n, m)
        if bytes(np.packbits(np.asarray(got, np.uint8))) != stream:
            raise RuntimeError("syndrome of the result does not match the stream (bug)")

    changed = np.zeros((h, w), bool)
    changed[eligible] = flip
    info = dict(eligible=n, stream_bits=m, changed=changed, changed_count=int(flip.sum()),
                rate=m / n, width=-(-n // m))
    return (out if had_alpha else out[..., :3]), info


def stiger(path: str, payload=None) -> np.ndarray:
    """Aletheia-style simulator: cover path in, stego uint8 array out.

    payload None or "app" uses the app's rate; a number is stream bits per eligible
    pixel (not Aletheia's per-sample change probability). The seed comes from
    numpy's global generator, which Aletheia's `embed_message` seeds per image.
    """
    cover = np.asarray(Image.open(path))
    if cover.ndim == 2 or cover.dtype != np.uint8:
        cover = np.asarray(Image.open(path).convert("RGBA"))
    rate = None if payload in (None, "app") else float(payload)
    seed = int(np.random.randint(0, 2**31 - 1))
    return simulate(cover, rate=rate, seed=seed)[0]


def stiger_app(path: str, payload=None) -> np.ndarray:
    """As `stiger`, but always at the app's rate, whatever payload the caller passes
    (for tools that hard-code one, such as Aletheia's dci at 0.40)."""
    return stiger(path, None)


# ---------------------------------------------------------------------------
# Batch command line.
# ---------------------------------------------------------------------------


def _one(job: tuple[str, str, Optional[float], int]) -> str:
    src, dst, rate, seed = job
    img = Image.open(src)
    if img.mode not in ("RGB", "RGBA"):
        img = img.convert("RGBA")
    stego, info = simulate(np.asarray(img), rate=rate, seed=seed)
    Image.fromarray(stego).save(dst, "PNG")
    return f"{Path(src).name}\t{info['eligible']}\t{info['stream_bits']}\t{info['changed_count']}"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Stiger embedding simulator: a directory of PNG covers in, stego PNGs out.")
    ap.add_argument("src", type=Path, help="directory of covers (PNG)")
    ap.add_argument("dst", type=Path, help="output directory")
    ap.add_argument("--rate", type=float, default=None,
                    help="stream bits per eligible pixel; default: the app's rule, min(2100, N//8) bytes")
    ap.add_argument("--seed", type=int, default=None,
                    help="base seed; image i gets a seed derived from it and its file name")
    ap.add_argument("--jobs", type=int, default=1)
    a = ap.parse_args(argv)
    a.dst.mkdir(parents=True, exist_ok=True)
    jobs = []
    for f in sorted(a.src.glob("*.png")):
        if a.seed is None:
            seed = int.from_bytes(os.urandom(8), "big")
        else:
            seed = int.from_bytes(hashlib.sha256(f"{a.seed}/{f.name}".encode()).digest()[:8], "big")
        jobs.append((str(f), str(a.dst / f.name), a.rate, seed))
    print("file\teligible\tstream_bits\tchanged")
    if a.jobs > 1:
        with ProcessPoolExecutor(a.jobs) as ex:
            for line in ex.map(_one, jobs):
                print(line, flush=True)
    else:
        for j in jobs:
            print(_one(j), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
