//! Places the compiled eBPF object where the `embed-bpf` feature can find it.
//!
//! Without this, enabling the feature would require an environment variable at
//! compile time, which makes `--all-features` unbuildable and so makes the
//! feature invisible to every lint and test that uses it.
//!
//! When the object is absent an empty placeholder is written instead of failing
//! the build. `embedded_object` reports the emptiness as "not embedded", and the
//! binary falls back to loading from disk.

use std::path::PathBuf;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=EGRESSCOST_BPF_OBJECT");

    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let dest = out_dir.join("egresscost.bpf.o");

    if std::env::var_os("CARGO_FEATURE_EMBED_BPF").is_none() {
        // The feature is off, but the include site still has to compile.
        write_placeholder(&dest);
        return;
    }

    let source = std::env::var_os("EGRESSCOST_BPF_OBJECT").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../data/compiled/egresscost.bpf.o"),
        PathBuf::from,
    );
    println!("cargo::rerun-if-changed={}", source.display());

    if let Ok(bytes) = std::fs::read(&source) {
        println!(
            "cargo::warning=embedding {} KiB of eBPF programs from {}",
            bytes.len() / 1024,
            source.display()
        );
        std::fs::write(&dest, bytes).expect("writing the eBPF object into OUT_DIR");
    } else {
        println!(
            "cargo::warning=embed-bpf is on but there is no object at {}; \
             the binary will load one from disk instead. Build it with \
             `cargo xtask build-ebpf`.",
            source.display()
        );
        write_placeholder(&dest);
    }
}

fn write_placeholder(dest: &std::path::Path) {
    std::fs::write(dest, []).expect("writing the eBPF object placeholder");
}
