# Stiger Wire-Format Specification

<!-- public-mirror-banner -->

> **Public mirror.** This repository is automatically synchronised from the
> `spec/` directory of the (private) Stiger source tree. Filing issues against
> the spec here is fine; canonical edits happen upstream and propagate on
> every push to Stiger's `main`.

**Status:** current. `open-v2` and `stealth-v4` are the formats Stiger 1.0
(build 56) writes and reads.

This directory is the normative specification of the formats
[Stiger](https://onegoodman.studio/stiger) hides inside a PNG sticker. It
exists so that anyone can:

1. Read the spec and see what is on the wire.
2. Run a reference decoder (`reference/python/`, `reference/typescript/`) on
   a real sticker.
3. Compare the result against the test vectors (`test-vectors/`), which the
   app's own engine wrote.

If the app does anything different from what is written here, one of the two
has a bug: please report it (below).

**Stiger hides what a message says, how long it is and which sends carry
one. It does not hide that a sticker was changed**
([`THREAT_MODEL.md`](THREAT_MODEL.md), §3.1).

## Layout

| File | What it covers |
|------|----------------|
| [`lsb-layer.md`](lsb-layer.md) | From PNG pixels to a short byte stream: eligible pixels, the reading order, the syndrome-trellis code. Shared by both modes. |
| [`open-v2.md`](open-v2.md) | Open mode: public, no privacy. |
| [`stealth-v4.md`](stealth-v4.md) | Stealth mode: framing and cryptography. The mode that protects messages. |
| [`open-v1.md`](open-v1.md), [`stealth-v3.md`](stealth-v3.md) | **Superseded.** The formats of the TestFlight beta, kept as history; no decoder reads them. |
| [`reference/python/`](reference/python/) | Reference decoder, written from the spec alone; an encoder and an embedding simulator whose cost map is ported from the app. |
| [`reference/typescript/`](reference/typescript/) | Reference decoder for browsers and Node; the site's demo runs it. |
| [`test-vectors/`](test-vectors/) | Stickers, passwords and the expected text, written by the app's engine. |

## What is measured and what may change

**Measured:** how well detectors find a send, and that iMessage delivered a
PNG attachment unchanged between two iPhones (n = 2, 2026-10-10, on an
earlier engine; not repeated for 1.0, and not a guarantee). The numbers,
with their sample sizes and dates, are in the threat model (§3.1, §3.4).

**May change:** nothing in the current formats. A change that breaks a
decoder gets a new version number and a new file.

## Stability

Versioned by mode. The reference decoders read every version that reached a
released build.

`open-v1` and `stealth-v3` never did: they were the formats of the public
TestFlight beta, retired on 2026-11-08 with no compatibility period. Their
documents stay as history, and git keeps the old reference code. A sticker
made by a beta build does not open in a release build. Beta stickers (builds
through 48) also carry a `tEXt` chunk named `Comment`, a size pad of random
printable bytes; it is part of no format here, and every PNG library drops
it before it hands out pixels.

Only the decode path is normative. An attacker who can choose what to embed
already has the password, so how an encoder picks its changes is
implementation detail. `lsb-layer.md` §7 describes the app's encoder anyway,
as a SHOULD, because how detectable a carrier is depends on it.

## A note on transport

How a sticker reaches the recipient is outside the wire format: the
reference decoders take PNG bytes from any source. The app sends the PNG as
an image attachment (`MSConversation.insertAttachment`) and not through
Apple's sticker API, which re-encodes pictures. What was measured about
delivery is in the threat model, §3.4.

## Threat model and reports

This directory defines a wire format, not a threat model. What the formats
protect, what they do not and how we know is in
[`THREAT_MODEL.md`](THREAT_MODEL.md).

Found a difference between the app and this spec? Open an issue at
<https://github.com/axlerk/stiger-protocol/issues>. For an attack on the
format, write first to hello@onegoodman.studio with `[SECURITY]` in the
subject.

## License

| What | License | Text |
|------|---------|------|
| Reference decoders (`reference/`) | Apache-2.0 | [`LICENSE`](LICENSE) |
| Specification text (`*.md` in this directory) | CC BY 4.0 | [`LICENSE-DOCS`](LICENSE-DOCS) |
| Test vectors (`test-vectors/`) | CC BY 4.0 | [`LICENSE-DOCS`](LICENSE-DOCS) |
| [`THREAT_MODEL.md`](THREAT_MODEL.md), published with the spec | CC BY 4.0 | [`LICENSE-DOCS`](LICENSE-DOCS) |
| `legal/` (privacy policy, support page) | not covered: all rights reserved | — |

Copyright 2026 Pavel Khudiakov
([OneGoodMan.studio](https://onegoodman.studio)); see [`NOTICE`](NOTICE).
Writing your own implementation of the format is what this repository is
for: no permission needed, attribution appreciated.
