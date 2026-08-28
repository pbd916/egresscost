//! Embeds the compiled IP-range table.
//!
//! The table is a build artefact produced by `cargo xtask fetch-data`, not
//! something committed to the repository: it is a few megabytes that change
//! weekly, and a git history of it would be noise.
//!
//! When it is absent an empty table is embedded instead of failing the build.
//! A contributor running `cargo test` for the first time should not have to
//! download sixty thousand prefixes, and the tool says loudly at runtime when
//! no ranges are loaded.

use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let dest = out_dir.join("ranges.bin");

    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../data/compiled/ranges.bin");
    println!("cargo::rerun-if-changed={}", source.display());
    println!("cargo::rerun-if-changed=build.rs");

    if let Ok(bytes) = std::fs::read(&source) {
        println!(
            "cargo::warning=embedding {} KiB of cloud IP ranges",
            bytes.len() / 1024
        );
        std::fs::write(&dest, bytes).expect("writing the range table into OUT_DIR");
    } else {
        println!(
            "cargo::warning=no compiled IP ranges at {}; embedding an empty table. \
             Run `cargo xtask fetch-data` to resolve cloud destinations.",
            source.display()
        );
        // An empty but well-formed table, so the runtime decode succeeds and the
        // emptiness is reported rather than crashing.
        std::fs::write(&dest, empty_table()).expect("writing the empty range table");
    }
}

/// The same layout `egresscost-netmap::encode(&[])` produces.
///
/// Written out by hand rather than by depending on the crate: a build script
/// that depends on a workspace member makes every change to that member
/// rebuild this one.
fn empty_table() -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend_from_slice(b"EGRC");
    out.extend_from_slice(&1u16.to_le_bytes()); // format version
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&0u32.to_le_bytes()); // string count
    out.extend_from_slice(&0u32.to_le_bytes()); // prefix count
    out
}
