//! Drives the built binary the way a user does.
//!
//! Unit tests cover each piece; these prove the pieces are wired together, and
//! they run on any operating system because they go through replay rather than
//! through the kernel.

use std::io::Write;
use std::process::Command;

/// A capture as `egresscost record` writes one: a header line, then frames.
///
/// Written literally rather than by calling the library, so a change to the
/// format that breaks other people's recordings fails here.
const CAPTURE: &str = r#"{"version":1,"tool_version":"0.1.0","collector":"ebpf","provider":"aws","region":"us-east-1","availability_zone":"us-east-1a","egress_via_nat":true}
{"elapsed_ms":500,"deltas":[{"tgid":100,"start_time_ns":1,"cgroup_id":0,"dest":"203.0.113.9","dport":443,"proto":"tcp","bytes":5368709120,"packets":3600},{"tgid":200,"start_time_ns":2,"cgroup_id":0,"dest":"10.0.9.9","dport":5432,"proto":"tcp","bytes":1073741824,"packets":700}],"processes":[{"tgid":100,"start_time_ns":1,"comm":"nginx","cmdline":"nginx: worker process"},{"tgid":200,"start_time_ns":2,"comm":"pgbouncer"}],"stats":{"unattributed_bytes":0,"unattributed_packets":0,"flow_map_full":0,"unsupported_proto":0}}
{"elapsed_ms":1000,"deltas":[{"tgid":100,"start_time_ns":1,"dest":"203.0.113.9","dport":443,"proto":"tcp","bytes":5368709120,"packets":3600}],"processes":[],"stats":{"unattributed_bytes":1048576,"unattributed_packets":700,"flow_map_full":0,"unsupported_proto":0}}
"#;

fn binary() -> std::path::PathBuf {
    // The test binary sits next to the one under test.
    let mut path = std::env::current_exe().expect("test binary path");
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    path.join(format!("egresscost{}", std::env::consts::EXE_SUFFIX))
}

struct Capture {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
}

fn capture() -> Capture {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("capture.jsonl");
    let mut file = std::fs::File::create(&path).expect("create capture");
    file.write_all(CAPTURE.as_bytes()).expect("write capture");
    Capture { _dir: dir, path }
}

fn run(args: &[&str]) -> (String, String, bool) {
    let output = Command::new(binary())
        .args(args)
        .output()
        .expect("running egresscost");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.success(),
    )
}

fn replay(capture: &Capture, extra: &[&str]) -> (String, String, bool) {
    let path = capture.path.display().to_string();
    let mut args = vec![
        "replay",
        path.as_str(),
        "--report",
        "--provider",
        "aws",
        "--region",
        "us-east-1",
        "--availability-zone",
        "us-east-1a",
        "--nat",
        "on",
    ];
    args.extend_from_slice(extra);
    run(&args)
}

#[test]
fn the_binary_reports_its_version() {
    let (stdout, _, ok) = run(&["--version"]);
    assert!(ok);
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")), "{stdout}");
}

#[test]
fn replaying_a_capture_prices_it() {
    let capture = capture();
    let (stdout, stderr, ok) = replay(&capture, &[]);
    assert!(ok, "stderr: {stderr}");

    // 10 GiB of internet egress at $0.09, plus NAT processing on it.
    assert!(stdout.contains("nginx"), "{stdout}");
    assert!(stdout.contains("$0.90"), "{stdout}");
    assert!(stdout.contains("aws us-east-1 (us-east-1a)"), "{stdout}");
}

#[test]
fn a_replayed_capture_reports_the_rates_that_were_recorded() {
    // Two frames covering one second of capture. Replay takes microseconds, so
    // using wall-clock here would report a rate thousands of times too high.
    let capture = capture();
    let (stdout, _, ok) = replay(&capture, &[]);
    assert!(ok);
    assert!(stdout.contains("sampled 1s"), "{stdout}");
    assert!(stdout.contains("10.0 GiB/s"), "{stdout}");
}

#[test]
fn nat_processing_is_charged_and_shown_apart_from_egress() {
    let capture = capture();
    let (stdout, _, ok) = replay(&capture, &[]);
    assert!(ok);
    assert!(stdout.contains("NAT on"), "{stdout}");
    // 10 GiB through the gateway at $0.045.
    assert!(stdout.contains("$0.45 NAT"), "{stdout}");
}

#[test]
fn private_traffic_is_flagged_unpriced_rather_than_priced_wrongly() {
    let capture = capture();
    let (stdout, _, ok) = replay(&capture, &[]);
    assert!(ok);
    assert!(stdout.contains("pgbouncer"), "{stdout}");
    assert!(stdout.contains("unpriced"), "{stdout}");
    assert!(
        stdout.contains("--az-map"),
        "must say how to fix it: {stdout}"
    );
}

#[test]
fn an_az_map_promotes_private_traffic_to_a_priced_path() {
    let capture = capture();
    let dir = tempfile::tempdir().unwrap();
    let map = dir.path().join("zones.txt");
    std::fs::write(&map, "10.0.9.0/24 = us-east-1b\n").unwrap();

    let (stdout, stderr, ok) = replay(&capture, &["--az-map", map.to_str().unwrap()]);
    assert!(ok, "stderr: {stderr}");
    // 1 GiB cross-zone at $0.01.
    assert!(stdout.contains("$0.01"), "{stdout}");
    assert!(!stdout.contains("unpriced"), "{stdout}");
}

#[test]
fn the_json_report_is_machine_readable_and_keeps_money_exact() {
    let capture = capture();
    let (stdout, stderr, ok) = replay(&capture, &["--format", "json"]);
    assert!(ok, "stderr: {stderr}");

    let doc: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(doc["host"]["region"], "us-east-1");
    assert_eq!(doc["totals"]["bytes"], 11_811_160_064u64);
    assert_eq!(doc["totals"]["egress_cost_nano_usd"], 900_000_000u64);
    assert_eq!(doc["totals"]["nat_cost_nano_usd"], 450_000_000u64);
    assert!(doc["pricing"]["egress_via_nat"].as_bool().unwrap());
}

#[test]
fn the_csv_report_has_one_row_per_node() {
    let capture = capture();
    let (stdout, stderr, ok) = replay(&capture, &["--format", "csv"]);
    assert!(ok, "stderr: {stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(lines[0].starts_with("depth,label,"), "{}", lines[0]);
    assert!(lines.len() > 2, "{stdout}");
}

#[test]
fn unattributed_bytes_are_reported_not_dropped() {
    let capture = capture();
    let (stdout, _, ok) = replay(&capture, &[]);
    assert!(ok);
    // The second frame's stats record bytes the kernel could not attribute.
    // They must reach the reader.
    assert!(
        stdout.contains("unattributed") || stdout.contains("could not be attached"),
        "{stdout}"
    );
}

#[test]
fn a_capture_recorded_without_an_identity_says_so_and_prices_nothing() {
    // Recording on a host whose metadata service was unreachable produces a
    // capture with no provider or region. Replaying it must say so rather than
    // pick a plausible region and price everything against it.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anonymous.jsonl");
    let anonymous = CAPTURE
        .replace(r#""provider":"aws","#, "")
        .replace(r#""region":"us-east-1","#, "")
        .replace(r#""availability_zone":"us-east-1a","#, "");
    std::fs::write(&path, &anonymous).unwrap();

    let (stdout, _, ok) = run(&["replay", path.to_str().unwrap(), "--report"]);
    assert!(ok, "an unknown location is not a failure, just a caveat");
    assert!(
        stdout.contains("host location unknown"),
        "should not invent a location: {stdout}"
    );
    assert!(
        stdout.contains("--provider"),
        "should say how to fix it: {stdout}"
    );
}

#[test]
fn a_missing_capture_fails_with_a_message_naming_the_file() {
    let (_, stderr, ok) = run(&["replay", "/nonexistent/capture.jsonl", "--report"]);
    assert!(!ok);
    assert!(stderr.contains("capture.jsonl"), "{stderr}");
}

#[test]
fn a_capture_from_another_format_version_is_refused_by_version() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("future.jsonl");
    std::fs::write(
        &path,
        r#"{"version":99,"tool_version":"9.9.9","collector":"ebpf"}
"#,
    )
    .unwrap();

    let (_, stderr, ok) = run(&["replay", path.to_str().unwrap(), "--report"]);
    assert!(!ok);
    assert!(stderr.contains("version"), "{stderr}");
}

#[test]
fn a_malformed_zone_map_names_the_offending_line() {
    let capture = capture();
    let dir = tempfile::tempdir().unwrap();
    let map = dir.path().join("zones.txt");
    std::fs::write(&map, "10.0.9.0/24 = us-east-1b\nnonsense here\n").unwrap();

    let (_, stderr, ok) = replay(&capture, &["--az-map", map.to_str().unwrap()]);
    assert!(!ok);
    assert!(stderr.contains("line 2"), "{stderr}");
}

#[test]
fn the_price_table_can_be_replaced_from_the_command_line() {
    // The list prices shipped are not what anyone with volume actually pays.
    let dir = tempfile::tempdir().unwrap();
    let prices = dir.path().join("mine.toml");
    std::fs::write(
        &prices,
        r#"
[meta]
retrieved = "2026-08-27"
currency = "USD"

[providers.aws]
billing_unit = "gibibyte"
source = "our enterprise agreement"

[providers.aws.default]
internet = "0.02"
inter_cloud = "0.02"
cross_region = "0.01"
cross_az = "0.005"
intra_region = "0.00"
nat_processing = "0.02"
"#,
    )
    .unwrap();

    let capture = capture();
    let (stdout, stderr, ok) = replay(&capture, &["--prices", prices.to_str().unwrap()]);
    assert!(ok, "stderr: {stderr}");
    // 10 GiB at the negotiated $0.02 rather than the list $0.09.
    assert!(stdout.contains("$0.20"), "{stdout}");
}

#[test]
fn an_invalid_price_table_is_refused_with_the_reason() {
    let dir = tempfile::tempdir().unwrap();
    let prices = dir.path().join("broken.toml");
    std::fs::write(&prices, "this is not toml = = =\n").unwrap();

    let capture = capture();
    let (_, stderr, ok) = replay(&capture, &["--prices", prices.to_str().unwrap()]);
    assert!(!ok);
    assert!(stderr.contains("broken.toml"), "{stderr}");
}

#[test]
fn the_prices_command_shows_rates_at_their_real_precision() {
    let (stdout, stderr, ok) = run(&["--provider", "aws", "--region", "ap-south-1", "prices"]);
    assert!(ok, "stderr: {stderr}");
    // Cent rounding would show these as $0.11 and $0.05.
    assert!(stdout.contains("$0.1093"), "{stdout}");
    assert!(stdout.contains("$0.045"), "{stdout}");
    assert!(stdout.contains("first paid tier"), "{stdout}");
}

#[test]
fn the_prices_command_cites_a_source_for_every_provider() {
    let (stdout, _, ok) = run(&["--provider", "aws", "--region", "us-east-1", "prices"]);
    assert!(ok);
    for provider in ["aws", "gcp", "azure"] {
        assert!(stdout.contains(provider), "{provider} missing: {stdout}");
    }
    assert!(stdout.contains("https://"), "{stdout}");
}

#[test]
fn live_collection_on_a_non_linux_host_explains_the_alternative() {
    if cfg!(target_os = "linux") {
        return;
    }
    let (_, stderr, ok) = run(&["report", "--duration", "1s"]);
    assert!(!ok);
    assert!(stderr.contains("needs Linux"), "{stderr}");
    assert!(stderr.contains("record"), "must point at replay: {stderr}");
}

#[test]
fn preflight_on_a_host_that_cannot_run_it_says_what_is_wrong() {
    let dir = tempfile::tempdir().unwrap();
    let (stdout, _, ok) = run(&["--cgroup", dir.path().to_str().unwrap(), "preflight"]);
    // On macOS every check fails; on a Linux CI runner the cgroup check fails
    // because the directory is empty. Either way it must explain itself.
    assert!(!ok, "an empty cgroup directory cannot pass: {stdout}");
    assert!(stdout.contains("cgroup"), "{stdout}");
    assert!(
        stdout.contains("->"),
        "every failure needs a remedy: {stdout}"
    );
}

#[test]
fn an_unknown_option_is_refused_rather_than_ignored() {
    let (_, stderr, ok) = run(&["--regoin", "eu-west-1"]);
    assert!(!ok);
    assert!(
        stderr.contains("--regoin") || stderr.contains("unexpected"),
        "{stderr}"
    );
}

#[test]
fn a_capture_prices_itself_from_the_identity_it_recorded() {
    // A recording knows which cloud and region it was taken in. Making the
    // reader re-supply that turns every shared capture into a puzzle, and
    // quietly prices it as "unknown" when they forget.
    let capture = capture();
    let path = capture.path.display().to_string();
    let (stdout, stderr, ok) = run(&["replay", path.as_str(), "--report"]);

    assert!(ok, "stderr: {stderr}");
    assert!(stdout.contains("aws us-east-1 (us-east-1a)"), "{stdout}");
    assert!(
        stdout.contains("$0.90"),
        "the internet egress should be priced: {stdout}"
    );
}

#[test]
fn a_recorded_nat_decision_is_honoured_on_replay() {
    let capture = capture();
    let path = capture.path.display().to_string();
    let (stdout, _, ok) = run(&["replay", path.as_str(), "--report"]);
    assert!(ok);
    // The capture header says egress_via_nat: true.
    assert!(stdout.contains("NAT on"), "{stdout}");
    assert!(stdout.contains("$0.45 NAT"), "{stdout}");
}

#[test]
fn the_command_line_still_overrides_what_a_capture_recorded() {
    let capture = capture();
    let path = capture.path.display().to_string();
    let (stdout, _, ok) = run(&[
        "replay",
        path.as_str(),
        "--report",
        "--region",
        "sa-east-1",
        "--nat",
        "off",
    ]);
    assert!(ok);
    assert!(stdout.contains("sa-east-1"), "{stdout}");
    assert!(stdout.contains("NAT off"), "{stdout}");
    // sa-east-1 internet egress is $0.15/GiB, not us-east-1's $0.09.
    assert!(stdout.contains("$1.50"), "{stdout}");
}
