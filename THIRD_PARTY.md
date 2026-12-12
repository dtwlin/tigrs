# Third-Party Notices & Attribution

`tigrs` is dual-licensed under the **MIT License** ([`LICENSE-MIT`](LICENSE-MIT)) and the **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE)) (`MIT OR Apache-2.0`).

---

## 1. Rust Dependencies

`tigrs` is built in 100% safe Rust (`#![forbid(unsafe_code)]`) with zero C dependencies and links against pure-Rust crates from the Rust community under compatible open-source licenses:

- **MIT OR Apache-2.0**: `gix` (`gitoxide` suite), `gix-commitgraph`, `crossterm`, `clap`, `clap_complete`, `clap_mangen`, `syntect`, `two-face`, `rustix`, `signal-hook`, `rayon`, `crossbeam-channel`, `regex`, `thiserror`, `unicode-segmentation`, `unicode-width`, `toml`, `toml_edit`, `serde`, `parking_lot`, `hashbrown`, `indexmap`, `smallvec`, `arrayvec`, `bitflags`, `itoa`, `memchr`, `scopeguard`, `tempfile`.
- **MIT**: `clru`, `loom` (optional concurrency model-checking dependency gated by the `loom` feature in `tigrs-core`).
- **CC0-1.0**: `notify` (cross-platform filesystem watcher).
- **MPL-2.0**: `uluru` (transitive dependency via `gix-pack`).
- **Zlib**: `zlib-rs` (pure-Rust DEFLATE decompression via `gix`), `foldhash` (transitive fast hashing).
- **BSL-1.0**: `xxhash-rust` (transitive dependency via `notify`).
- **ISC**: `inotify` / `inotify-sys` (Linux filesystem events via `notify`).

---

## 2. Historical & Design Inspiration

`tigrs` is an independent, clean-room pure-Rust terminal user interface lightly inspired by the [tig](https://github.com/jonas/tig) project by Jonas Fonseca. No source code from `tig` or `git` is included in `tigrs`.
