//! Build automation for egresscost.
//!
//! Two jobs the ordinary cargo build cannot do: fetching and compiling the
//! cloud IP-range tables, and building the eBPF crate, which needs a different
//! target and a different toolchain.

// This is a binary with no public API, so items being unreachable from outside
// says nothing useful here.
#![allow(unreachable_pub)]

mod ingest;

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

/// Stable endpoints. Azure publishes none, which is why it is handled apart.
const AWS_RANGES_URL: &str = "https://ip-ranges.amazonaws.com/ip-ranges.json";
const GCP_RANGES_URL: &str = "https://www.gstatic.com/ipranges/cloud.json";
const AZURE_DOWNLOAD_PAGE: &str = "https://www.microsoft.com/en-us/download/details.aspx?id=56519";

/// Refuse a table this small: it means a fetch returned an error page that
/// happened to parse, and shipping it would resolve real cloud traffic as
/// internet at the wrong rate.
const MIN_PLAUSIBLE_PREFIXES: usize = 1_000;

#[derive(Parser)]
#[command(name = "xtask", about = "Build automation for egresscost")]
struct Cli {
    #[command(subcommand)]
    command: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Download the cloud IP-range files, then compile them.
    FetchData {
        /// Azure publishes no stable "latest" URL, so its weekly file must be
        /// supplied. Pass the downloaded `ServiceTags_Public` JSON, or a URL.
        #[arg(long, value_name = "PATH_OR_URL")]
        azure: Option<String>,
        /// Compile even if Azure is missing. The resulting table resolves AWS
        /// and GCP only, and the binary says so.
        #[arg(long)]
        allow_missing_azure: bool,
    },
    /// Compile the already-downloaded range files into the binary table.
    CompileData {
        #[arg(long)]
        allow_missing_azure: bool,
    },
    /// Build the eBPF programs. Needs a nightly toolchain and bpf-linker.
    BuildEbpf {
        #[arg(long)]
        release: bool,
    },
    /// Fail if the rate table is older than the allowed age.
    CheckPrices {
        #[arg(long, default_value_t = 90)]
        max_age_days: i64,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let root = repo_root()?;

    match cli.command {
        Task::FetchData {
            azure,
            allow_missing_azure,
        } => {
            fetch_data(&root, azure.as_deref())?;
            compile_data(&root, allow_missing_azure)
        }
        Task::CompileData {
            allow_missing_azure,
        } => compile_data(&root, allow_missing_azure),
        Task::BuildEbpf { release } => build_ebpf(&root, release),
        Task::CheckPrices { max_age_days } => check_prices(&root, max_age_days),
    }
}

fn repo_root() -> Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .context("xtask is not inside the repository")
}

/// Downloads with `curl` rather than an HTTP crate.
///
/// # Errors
/// Fails if curl is absent or the transfer does not succeed.
///
/// This runs on a developer machine or a CI runner, both of which have curl,
/// and it keeps a TLS stack out of the dependency tree of a tool whose whole
/// pitch involves auditing what it ships.
fn download(url: &str, into: &Path) -> Result<()> {
    println!("fetching {url}");
    let status = Command::new("curl")
        .args([
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--retry",
            "3",
            "--max-time",
            "120",
            "--output",
        ])
        .arg(into)
        .arg(url)
        .status()
        .context("could not run curl; install it or download the file manually")?;
    if !status.success() {
        bail!("curl failed for {url}");
    }
    Ok(())
}

fn fetch_data(root: &Path, azure: Option<&str>) -> Result<()> {
    let vendor = root.join("data/vendor");
    std::fs::create_dir_all(&vendor)?;

    download(AWS_RANGES_URL, &vendor.join("aws-ip-ranges.json"))?;
    download(GCP_RANGES_URL, &vendor.join("gcp-cloud.json"))?;

    let azure_dest = vendor.join("azure-service-tags.json");
    match azure {
        Some(spec) if spec.starts_with("http") => download(spec, &azure_dest)?,
        Some(spec) => {
            std::fs::copy(spec, &azure_dest).with_context(|| format!("could not copy {spec}"))?;
            println!("copied {spec}");
        }
        None => {
            println!(
                "\nAzure ranges not fetched. Microsoft publishes no stable URL for the\n\
                 weekly ServiceTags_Public file, so scraping it unattended would break\n\
                 quietly. Download it from:\n\n  {AZURE_DOWNLOAD_PAGE}\n\n\
                 then re-run with --azure <path>. Without it the table resolves AWS and\n\
                 GCP only, and egresscost says so in its header.\n"
            );
        }
    }
    Ok(())
}

fn compile_data(root: &Path, allow_missing_azure: bool) -> Result<()> {
    let vendor = root.join("data/vendor");
    let mut rows = Vec::new();
    let mut skipped = Vec::new();

    let mut load = |name: &str,
                    parse: fn(&str) -> Result<ingest::Ingested, serde_json::Error>,
                    required: bool|
     -> Result<bool> {
        let path = vendor.join(name);
        if !path.exists() {
            if required {
                bail!(
                    "{} is missing. Run `cargo xtask fetch-data` first.",
                    path.display()
                );
            }
            return Ok(false);
        }
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        let ingested = parse(&text).with_context(|| format!("parsing {}", path.display()))?;
        println!(
            "{name}: {} prefixes, {} skipped, upstream version {:?}",
            ingested.rows.len(),
            ingested.skipped.len(),
            ingested.upstream_version
        );
        rows.extend(ingested.rows);
        skipped.extend(ingested.skipped);
        Ok(true)
    };

    load("aws-ip-ranges.json", ingest::ingest_aws, true)?;
    load("gcp-cloud.json", ingest::ingest_gcp, true)?;
    let have_azure = load("azure-service-tags.json", ingest::ingest_azure, false)?;

    if !have_azure && !allow_missing_azure {
        bail!(
            "Azure ranges are missing, so Azure destinations would resolve as plain \
             internet and be priced at the wrong rate. Supply them with \
             `cargo xtask fetch-data --azure <path>`, or accept the gap with \
             --allow-missing-azure."
        );
    }

    if rows.len() < MIN_PLAUSIBLE_PREFIXES {
        bail!(
            "only {} prefixes were read, which is far too few to be a real range table. \
             A fetch probably returned an error page.",
            rows.len()
        );
    }

    for s in skipped.iter().take(10) {
        eprintln!("skipped {:?} {}: {}", s.provider, s.prefix, s.reason);
    }
    if skipped.len() > 10 {
        eprintln!("... and {} more skipped prefixes", skipped.len() - 10);
    }

    let encoded = egresscost_netmap::encode(&rows);

    // Decoding what was just written proves the artefact is readable before it
    // is shipped, rather than at somebody's first run.
    let map = egresscost_netmap::decode(&encoded)
        .context("the table just written could not be read back")?;

    let out_dir = root.join("data/compiled");
    std::fs::create_dir_all(&out_dir)?;
    let out = out_dir.join("ranges.bin");
    std::fs::write(&out, &encoded)?;

    println!(
        "wrote {} ({} prefixes, {} names, {} KiB)",
        out.display(),
        map.len(),
        map.interned_strings(),
        encoded.len() / 1024
    );
    Ok(())
}

fn build_ebpf(root: &Path, release: bool) -> Result<()> {
    let manifest = root.join("crates/egresscost-ebpf/Cargo.toml");
    let mut args = vec![
        "+nightly".to_owned(),
        "build".to_owned(),
        "--manifest-path".to_owned(),
        manifest.display().to_string(),
        "--target".to_owned(),
        "bpfel-unknown-none".to_owned(),
        "-Zbuild-std=core".to_owned(),
    ];
    if release {
        args.push("--release".to_owned());
    }

    println!("cargo {}", args.join(" "));
    let status = Command::new("cargo")
        .args(&args)
        .status()
        .context("could not run cargo")?;
    if !status.success() {
        bail!(
            "building the eBPF programs failed. This needs a nightly toolchain and \
             bpf-linker: rustup toolchain install nightly --component rust-src && \
             cargo binstall bpf-linker"
        );
    }

    let profile = if release { "release" } else { "debug" };
    let built = root
        .join("crates/egresscost-ebpf/target/bpfel-unknown-none")
        .join(profile)
        .join("egresscost");
    if !built.exists() {
        bail!(
            "expected the object at {} but it is not there",
            built.display()
        );
    }

    let out_dir = root.join("data/compiled");
    std::fs::create_dir_all(&out_dir)?;
    let out = out_dir.join("egresscost.bpf.o");
    std::fs::copy(&built, &out)?;
    println!(
        "wrote {} ({} KiB)",
        out.display(),
        std::fs::metadata(&out)?.len() / 1024
    );
    Ok(())
}

fn check_prices(root: &Path, max_age_days: i64) -> Result<()> {
    let path = root.join("data/pricing/prices.toml");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let table = egresscost_pricing::PriceTable::from_toml(&text)?;

    let retrieved = &table.meta().retrieved;
    let age = egresscost_pricing::age_in_days(retrieved)
        .with_context(|| format!("`retrieved` is {retrieved:?}, which is not YYYY-MM-DD"))?;

    if age > max_age_days {
        bail!(
            "the rate table was retrieved {retrieved}, {age} days ago (limit {max_age_days}). \
             Refresh it from the source URLs in the file and update `retrieved`."
        );
    }
    println!("rate table is {age} days old, within the {max_age_days} day limit");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_rate_table_passes_its_own_age_check() {
        let root = repo_root().unwrap();
        check_prices(&root, 90).expect("the shipped table is current");
    }

    #[test]
    fn a_stale_rate_table_fails_the_check() {
        // Proves the check is wired up, not just that today's table passes.
        let root = repo_root().unwrap();
        let err = check_prices(&root, -1).unwrap_err().to_string();
        assert!(
            err.contains("Refresh it") || err.contains("days ago"),
            "{err}"
        );
    }
}
