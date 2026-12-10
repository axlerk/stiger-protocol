# Reference Decoder and Encoder (Python)

Independent decoder for the Stiger wire format, no Stiger code involved,
written from [`../../lsb-layer.md`](../../lsb-layer.md),
[`../../stealth-v4.md`](../../stealth-v4.md) and
[`../../open-v2.md`](../../open-v2.md) only:

- `stiger_transport.py` — the transport layer: eligible pixels, the permuted
  walk, the sub-matrix generator and the syndrome `H · y`. Standard library.
- `stiger_decode.py` — the two modes' framing and cryptography.
- `stiger_encode.py` — a reference **encoder** (Viterbi over the trellis with
  HILL costs, ±1 matching), so the spec can be exercised end to end without
  the Swift engine. The decode path is what the spec makes normative; the
  encoder follows `lsb-layer.md` §7, which is informative.
- `stiger_sim.py` — an embedding **simulator** for steganalysis (below).
  Unlike the decoder, its cost map is ported from the app's `HILLCost.swift`
  on purpose, so that it changes the same pixels the app does; the encoder
  uses the same map.

## Setup

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

## Decode an open-mode sticker

```bash
python stiger_decode.py path/to/sticker.png
```

## Decode a stealth-mode sticker

```bash
python stiger_decode.py path/to/sticker.png --password 'your passphrase'
```

A wrong password is indistinguishable from "no payload" — that is by
design. See [`../../stealth-v4.md`](../../stealth-v4.md) §4.

## Encode a sticker

```bash
python stiger_encode.py in.png out.png --message 'hello'                   # open-v2
python stiger_encode.py in.png out.png --message 'hello' --password 'pw'   # stealth-v4
python stiger_encode.py in.png out.png                                     # a plain send: random stream
```

A 512×512 sticker takes a few seconds (the Viterbi search is plain numpy).
The encoder checks its own output: the decoder's syndrome of the written
carrier must equal the stream.

## Simulate the embedding (for steganalysis)

`stiger_sim.py` produces cover/stego pairs the way a Stiger send changes a
picture, without a message or password: every send carries a stream of
`min(2100, N // 8)` bytes, so the changes do not depend on what is sent.

```bash
python stiger_sim.py covers/ stego/ --seed 1 --jobs 4          # the app's rate
python stiger_sim.py covers/ stego/ --seed 1 --rate 0.2        # a payload sweep
```

```python
from stiger_sim import simulate, stiger
stego, info = simulate(cover, seed=7)   # uint8 HxWx3 or HxWx4; info["changed"] is the change map
X = stiger("cover.png", None)          # Aletheia-style: path and payload in, array out
X = stiger_app("cover.png", 0.40)      # always the app's rate (for tools that fix the payload)
```

- **Same changes as the app.** The cost map equals the app's byte for byte
  (`test_stiger_sim.py` checks it on the test vectors), and the search is the
  same Viterbi, so for one stream and walk the changed pixels are the app's.
- **Rate.** The app has no rate setting: `N` opaque pixels carry
  `8 · min(2100, N // 8)` bits, 0.064 bit per pixel on a fully opaque
  512×512 sticker. `--rate` (bits per opaque pixel) exists for sweeps;
  the code needs at least about 1/256.
- **Alpha.** Only pixels with alpha 255 are used; RGB counts as fully
  opaque. Red, green, alpha and every other pixel stay as they are.
- **Not simulated.** The app's PNG container (its chunks and compression)
  and its drawing pipeline, which goes through premultiplied alpha and can
  round the colour of semi-transparent pixels. Compare pixels, not files.
- About 2 s per 512×512 sticker on one core.

## Verify against test vectors

```bash
python verify_test_vectors.py ../../test-vectors
```

Decodes every PNG listed in `test-vectors/manifest.json` and checks each
result against its expected plaintext. Exit status `0` means the shipping
Swift engine produced output that matches this spec exactly.
