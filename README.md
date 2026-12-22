<h1 align="center">fpsdecrypt</h1>

<p align="center">
  <a href="https://github.com/ninnoh/fpsdecrypt/releases">
    <img src="https://img.shields.io/github/v/release/ninnoh/fpsdecrypt?logo=github&label=release" alt="Release">
  </a>
  <a href="https://www.rust-lang.org/">
    <img src="https://img.shields.io/badge/rust-1.88%2B-orange?logo=rust&logoColor=white" alt="Rust 1.88+">
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT License">
  </a>
  <img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey" alt="Platforms">
</p>

A fast, standalone, zero-runtime-dependency Rust CLI for decrypting **HLS `METHOD=SAMPLE-AES`** (RFC 8216 / MPEG-2 Stream Encryption Format) media files — both **MPEG-2 Transport Streams (`.ts`)** and **elementary audio/video streams** — given a known AES-128 content key and initialization vector (IV).

---

## Highlights

- **Single-pass streaming MPEG-TS processing:** Demuxes, decrypts, and re-packetizes `.ts` files directly in memory without temporary files or external `ffmpeg` demux/remux passes.
- **Hardware-accelerated AES-128:** Uses the pure-Rust `aes` crate with automatic runtime CPUID detection for **AES-NI** (`x86_64`) and **ARMv8 Crypto** (`aarch64`), with a portable pure-Rust fallback everywhere else.
- **Zero C / OpenSSL dependencies:** Compiles cleanly to small static binaries (~420 KB stripped) across Linux (`musl`), macOS (Intel & Apple Silicon), and Windows (`msvc`).
- **Familiar `mp4decrypt`-style CLI:** Supports `--key <HEX>`, `--key <KID>:<HEX>`, and repeatable per-PID `--key <PID>:<HEX>` / `--iv <PID>:<HEX>` for muxed transport streams with distinct video/audio keys.
- **Safe atomic `--in-place`:** Writes to a sibling temporary file and atomically replaces the input on success (including Windows overwrite handling), leaving the original untouched on any error.

---

## Supported Formats & Codecs

### MPEG-2 Transport Streams (`.ts`)

| Codec | Standard PMT `stream_type` | Apple `SAMPLE-AES` `stream_type` (rewritten on output) | Decryption Scheme |
|---|---|---|---|
| **H.264 / AVC** | `0x1B` | `0xDB` → `0x1B` | 32B leader + 1:9 AES-128-CBC per slice NAL |
| **H.265 / HEVC** | `0x24` | — | 32B leader + 1:9 AES-128-CBC per VCL slice NAL |
| **AAC (ADTS)** | `0x0F` | `0xCF` → `0x0F` | ADTS header (7/9B) + 16B leader + full-block AES-128-CBC |
| **AC-3** | `0x81`, `0x06` (desc `0x6A` / `AC-3`) | `0xC1` → `0x81` | 16B leader + full-block AES-128-CBC |
| **E-AC-3** | `0x87`, `0x06` (desc `0x7A` / `EAC3`) | `0xC2` → `0x87` | 16B leader + full-block AES-128-CBC |

- **PAT / PMT handling:** Parses PAT (`PID 0x0000`) and PMT automatically, rewrites Apple private `stream_type` identifiers back to standard MPEG-TS codes, and recalculates the MPEG-2 PSI CRC-32 (`0x04C11DB7`).
- **Timing & packet integrity:** Preserves PCR, PTS/DTS, adaptation flags, and valid 4-bit `continuity_counter` values across re-packetized 188-byte TS packets. Unencrypted PIDs (such as timed ID3 metadata `0x15` or PIDs without an assigned key) pass through untouched.

### Elementary Streams

| Format | Extensions | Notes |
|---|---|---|
| **E-AC-3** | `.ec3`, `.eac3` | Auto-distinguished from AC-3 via `bsid > 10`; strips per-segment `ID3v2` tags by default |
| **AC-3** | `.ac3` | ATSC A/52 Table 5.18 frame-size lookup (`fscod` / `frmsizecod`); strips `ID3v2` by default |
| **AAC ADTS** | `.aac` | Supports both 7-byte (`protection_absent=1`) and 9-byte (`protection_absent=0`) ADTS headers |
| **Raw H.264 / H.265** | `.h264`, `.264`, `.h265`, `.265`, `.hevc` | Annex-B 3-byte (`00 00 01`) and 4-byte (`00 00 00 01`) start codes |

---

## How `SAMPLE-AES` Decryption Works

All modes use **AES-128-CBC** (`NoPadding`, 16-byte blocks) with a pre-expanded key schedule reused across the entire file. The CBC IV resets to the base `--iv` at the start of **every** video NAL unit and **every** audio frame, so both individual HLS segments and concatenated multi-segment files using the same key/IV are handled in a single pass.

- **H.264 / H.265 Video (1:9 pattern):**
  - Only VCL slice NALs longer than 48 bytes are encrypted (H.264 types `1`, `5`; H.265 types `0..=9`, `16..=21`). Parameter sets (VPS/SPS/PPS), SEI, and AUD pass through unmodified.
  - One layer of Annex-B emulation prevention bytes (`0x00 0x00 0x03`) is stripped before decryption to restore the pre-encryption Annex-B NAL.
  - Bytes `0..32` are left clear; starting at byte `32`, 16-byte blocks are decrypted with 144 clear bytes (9 blocks) skipped between them, stopping while `pos + 16 < len` (leaving at least 1 trailing byte clear, per the HLS `SAMPLE-AES` specification).
- **Audio (E-AC-3, AC-3, AAC ADTS):**
  - Syncs on `0x0B 0x77` (AC-3/E-AC-3) or `0xFF 0xF0` mask (AAC ADTS), skips the unencrypted leader (`16` bytes for AC-3/E-AC-3; `header_len + 16` bytes for AAC), decrypts all full 16-byte blocks in-place, and leaves trailing `< 16` bytes clear.
  - Leading/inter-segment `ID3v2` tags are stripped by default for clean muxer compatibility (pass `--keep-id3` to preserve them).

---

## Installation & Building

### From Source

Requires Rust 1.88+ (2021 edition):

```sh
git clone https://github.com/ninnoh/fpsdecrypt.git
cd fpsdecrypt
cargo build --release
```

The compiled binary is at `target/release/fpsdecrypt`.

For maximum throughput on the local machine (optional — runtime AES-NI/ARMv8 detection is already enabled by default):

```sh
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

### Cross-Platform Builds

Pre-configured GitHub Actions workflow in [.github/workflows/release.yml](.github/workflows/release.yml) builds release archives and `SHA256SUMS.txt` on every `v*` tag for:

- `x86_64-unknown-linux-musl` (static)
- `aarch64-unknown-linux-musl` (static)
- `x86_64-apple-darwin`
- `aarch64-apple-darwin`
- `x86_64-pc-windows-msvc`

---

## CLI Usage

```text
fpsdecrypt [OPTIONS] --key <[PID:]HEX> --iv <[PID:]HEX> <INPUT> [OUTPUT]
```

### Options

| Flag | Required | Default | Description |
|---|---|---|---|
| `--key <[PID:]HEX>` | Yes | — | 32-char hex AES-128 key. Repeatable. Accepts `<HEX>`, `<32-HEX-KID>:<HEX>`, or `<PID>:<HEX>` (decimal or `0x` hex PID, `0..=8191`). |
| `--iv <[PID:]HEX>` | Yes | — | 32-char hex 16-byte IV (optional `0x` prefix). Repeatable with optional `<PID>:` prefix. |
| `--format <FMT>` | No | `auto` | Input format: `auto`, `ts`, `ec3`, `ac3`, `aac`, `h264`, `h265`. Auto-detects via magic bytes, then file extension. |
| `--keep-id3` | No | `false` | Preserve `ID3v2` tags in elementary audio outputs instead of stripping them. |
| `--in-place` | No | `false` | Decrypt to `<INPUT>.dec.tmp` and atomically replace `<INPUT>` on success. |
| `--show-progress` | No | `false` | Print throttled progress (`%` and MB) to `stderr`. |
| `-q, --quiet` | No | `false` | Suppress all informational `stderr` output. |
| `-v, --verbose` | No | `false` | Print detected PIDs, packet/NAL/frame counts, and throughput (MB/s) to `stderr`. |
| `-V, --version` | No | — | Print version and exit `0`. |
| `-h, --help` | No | — | Print help and exit `0`. |

### Exit Codes

- `0` — Success
- `1` — Runtime, I/O, or stream parse error (original file untouched on `--in-place`)
- `2` — Invalid CLI arguments or malformed hex key/IV

### Examples

```sh
# Decrypt an MPEG-TS file
fpsdecrypt -v --show-progress \
  --key 00112233445566778899aabbccddeeff \
  --iv  ffeeddccbbaa99887766554433221100 \
  encrypted.ts decrypted.ts

# Decrypt in place (elementary audio, stripping ID3v2 tags)
fpsdecrypt --in-place \
  --key 00112233445566778899aabbccddeeff \
  --iv  ffeeddccbbaa99887766554433221100 \
  audio.ec3

# Per-PID keys/IVs in a muxed MPEG-TS (decimal or 0x hex PID)
fpsdecrypt -v \
  --key 258:00112233445566778899aabbccddeeff \
  --key 0x101:11223344556677889900aabbccddeeff \
  --iv  ffeeddccbbaa99887766554433221100 \
  muxed.ts decrypted.ts

# Optional: remux decrypted TS into MP4 without re-encoding
ffmpeg -i decrypted.ts -c copy output.mp4
```

---

## Dependencies

`fpsdecrypt` intentionally keeps its dependency tree tiny (3 direct crates, 12 total crates in `Cargo.lock`, zero C/unsafe FFI):

| Crate | Purpose |
|---|---|
| [`aes`](https://crates.io/crates/aes) `0.8` | AES-128 block cipher with automatic runtime AES-NI (`x86_64`) and ARMv8 Crypto (`aarch64`) acceleration |
| [`memchr`](https://crates.io/crates/memchr) `2` | SIMD-accelerated byte scanning for Annex-B start codes |
| [`pico-args`](https://crates.io/crates/pico-args) `0.5` | Zero-transitive-dependency CLI argument parser |

---

## Project Layout

```text
fpsdecrypt/
├── Cargo.toml
├── LICENSE
├── README.md
├── .github/workflows/release.yml   # Cross-platform CI & tag releases
└── src/
    ├── main.rs                     # CLI, key/IV parsing, format auto-detect, progress, atomic --in-place
    ├── crypto.rs                   # SampleAes (pre-expanded Aes128), KeyMap, in-place CBC & 1:9
    ├── nal.rs                      # H.264 / H.265 Annex-B scanner, EPB stripping, 1:9 decryption
    ├── audio.rs                    # ID3v2 stripper, E-AC-3 / AC-3 (bsid + A/52 table), AAC ADTS
    └── ts.rs                       # 188-byte MPEG-TS PAT/PMT parser & rewriter, PES reassembly/re-packetizer
```

---

## Testing

```sh
cargo test
```

Runs unit tests covering AES-128-CBC & 1:9 boundary conditions, H.264/H.265 NAL filtering & EPB round-trips, E-AC-3/ID3v2 and AAC ADTS framing, and MPEG-TS PMT stream-type rewriting with CRC-32 validation.

---

## License

[MIT](LICENSE)
