//! The recorded capture format.
//!
//! A capture is JSON Lines: a header, then one frame per poll. It is written
//! with explicit field-by-field structs rather than by deriving serialization
//! on the internal types, so refactoring the domain model cannot silently
//! change a file format that other people's recordings are written in.

use std::io::{BufRead, Write};
use std::net::IpAddr;

use egresscost_abi::{ProcKey, Proto};
use egresscost_core::{ContainerRef, FlowDelta, FlowId, KernelStats, PodRef, ProcessMeta};
use serde::{Deserialize, Serialize};

use crate::collector::{CollectError, Poll};

/// Bumped whenever the format changes in a way older readers cannot handle.
pub const CAPTURE_VERSION: u32 = 1;

/// First line of every capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureHeader {
    pub version: u32,
    pub tool_version: String,
    /// Free-form description of where this was recorded.
    #[serde(default)]
    pub collector: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub availability_zone: Option<String>,
    #[serde(default)]
    pub egress_via_nat: bool,
}

/// One poll's worth of observations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureFrame {
    /// Milliseconds since the capture started.
    pub elapsed_ms: u64,
    #[serde(default)]
    pub deltas: Vec<DeltaRecord>,
    #[serde(default)]
    pub processes: Vec<ProcessRecord>,
    #[serde(default)]
    pub stats: StatsRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaRecord {
    pub tgid: u32,
    pub start_time_ns: u64,
    #[serde(default)]
    pub cgroup_id: u64,
    pub dest: IpAddr,
    pub dport: u16,
    pub proto: String,
    pub bytes: u64,
    pub packets: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub tgid: u32,
    pub start_time_ns: u64,
    #[serde(default)]
    pub comm: Option<String>,
    #[serde(default)]
    pub cmdline: Option<String>,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub container_name: Option<String>,
    #[serde(default)]
    pub pod_namespace: Option<String>,
    #[serde(default)]
    pub pod_name: Option<String>,
    #[serde(default)]
    pub pod_workload: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsRecord {
    #[serde(default)]
    pub unattributed_packets: u64,
    #[serde(default)]
    pub unattributed_bytes: u64,
    #[serde(default)]
    pub flow_map_full: u64,
    #[serde(default)]
    pub unsupported_proto: u64,
}

impl DeltaRecord {
    fn to_delta(&self) -> Result<FlowDelta, CollectError> {
        let proto = match self.proto.as_str() {
            "tcp" => Proto::Tcp,
            "udp" => Proto::Udp,
            other => {
                return Err(CollectError::Malformed(format!(
                    "unknown protocol {other:?}"
                )))
            }
        };
        Ok(FlowDelta {
            id: FlowId {
                proc: ProcKey {
                    tgid: self.tgid,
                    start_time_ns: self.start_time_ns,
                },
                cgroup_id: self.cgroup_id,
                dest: self.dest,
                dport: self.dport,
                proto,
            },
            bytes: self.bytes,
            packets: self.packets,
        })
    }

    fn from_delta(d: &FlowDelta) -> Self {
        Self {
            tgid: d.id.proc.tgid,
            start_time_ns: d.id.proc.start_time_ns,
            cgroup_id: d.id.cgroup_id,
            dest: d.id.dest,
            dport: d.id.dport,
            proto: d.id.proto.as_str().to_owned(),
            bytes: d.bytes,
            packets: d.packets,
        }
    }
}

impl ProcessRecord {
    fn split(&self) -> (ProcKey, ProcessMeta) {
        let container = self.container_id.as_ref().map(|id| ContainerRef {
            id: id.clone(),
            name: self.container_name.clone(),
            pod: match (&self.pod_namespace, &self.pod_name) {
                (Some(ns), Some(name)) => Some(PodRef {
                    namespace: ns.clone(),
                    name: name.clone(),
                    workload: self.pod_workload.clone(),
                }),
                _ => None,
            },
        });
        (
            ProcKey {
                tgid: self.tgid,
                start_time_ns: self.start_time_ns,
            },
            ProcessMeta {
                comm: self.comm.clone(),
                cmdline: self.cmdline.clone(),
                container,
            },
        )
    }

    fn join(key: ProcKey, meta: &ProcessMeta) -> Self {
        let pod = meta.container.as_ref().and_then(|c| c.pod.as_ref());
        Self {
            tgid: key.tgid,
            start_time_ns: key.start_time_ns,
            comm: meta.comm.clone(),
            cmdline: meta.cmdline.clone(),
            container_id: meta.container.as_ref().map(|c| c.id.clone()),
            container_name: meta.container.as_ref().and_then(|c| c.name.clone()),
            pod_namespace: pod.map(|p| p.namespace.clone()),
            pod_name: pod.map(|p| p.name.clone()),
            pod_workload: pod.and_then(|p| p.workload.clone()),
        }
    }
}

impl CaptureFrame {
    /// Turns a recorded frame back into what a collector would have returned.
    pub fn to_poll(&self) -> Result<Poll, CollectError> {
        Ok(Poll {
            deltas: self
                .deltas
                .iter()
                .map(DeltaRecord::to_delta)
                .collect::<Result<_, _>>()?,
            processes: self.processes.iter().map(ProcessRecord::split).collect(),
            stats: KernelStats {
                unattributed_packets: self.stats.unattributed_packets,
                unattributed_bytes: self.stats.unattributed_bytes,
                flow_map_full: self.stats.flow_map_full,
                unsupported_proto: self.stats.unsupported_proto,
            },
        })
    }

    #[must_use]
    pub fn from_poll(elapsed_ms: u64, poll: &Poll) -> Self {
        Self {
            elapsed_ms,
            deltas: poll.deltas.iter().map(DeltaRecord::from_delta).collect(),
            processes: poll
                .processes
                .iter()
                .map(|(k, m)| ProcessRecord::join(*k, m))
                .collect(),
            stats: StatsRecord {
                unattributed_packets: poll.stats.unattributed_packets,
                unattributed_bytes: poll.stats.unattributed_bytes,
                flow_map_full: poll.stats.flow_map_full,
                unsupported_proto: poll.stats.unsupported_proto,
            },
        }
    }
}

/// Writes a capture to any sink.
#[derive(Debug)]
pub struct CaptureWriter<W: Write> {
    sink: W,
}

impl<W: Write> CaptureWriter<W> {
    /// Writes the header. Must be called before any frame.
    pub fn new(mut sink: W, header: &CaptureHeader) -> std::io::Result<Self> {
        serde_json::to_writer(&mut sink, header)?;
        sink.write_all(b"\n")?;
        Ok(Self { sink })
    }

    pub fn frame(&mut self, frame: &CaptureFrame) -> std::io::Result<()> {
        serde_json::to_writer(&mut self.sink, frame)?;
        self.sink.write_all(b"\n")?;
        Ok(())
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        self.sink.flush()
    }
}

/// Reads a capture written by [`CaptureWriter`].
pub fn read_capture<R: BufRead>(
    reader: R,
) -> Result<(CaptureHeader, Vec<CaptureFrame>), CollectError> {
    let mut lines = reader.lines();
    let first = lines
        .next()
        .transpose()?
        .ok_or_else(|| CollectError::Malformed("capture is empty".into()))?;

    let header: CaptureHeader = serde_json::from_str(&first)
        .map_err(|e| CollectError::Malformed(format!("bad capture header: {e}")))?;
    if header.version != CAPTURE_VERSION {
        return Err(CollectError::Malformed(format!(
            "capture version {} was written by a different release; this build reads version {}",
            header.version, CAPTURE_VERSION
        )));
    }

    let mut frames = Vec::new();
    for (n, line) in lines.enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        frames.push(
            serde_json::from_str(&line).map_err(|e| {
                CollectError::Malformed(format!("bad frame on line {}: {e}", n + 2))
            })?,
        );
    }
    Ok((header, frames))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> CaptureHeader {
        CaptureHeader {
            version: CAPTURE_VERSION,
            tool_version: "0.1.0".into(),
            collector: "ebpf".into(),
            provider: Some("aws".into()),
            region: Some("us-east-1".into()),
            availability_zone: Some("us-east-1a".into()),
            egress_via_nat: true,
        }
    }

    fn poll() -> Poll {
        Poll {
            deltas: vec![FlowDelta {
                id: FlowId {
                    proc: ProcKey {
                        tgid: 100,
                        start_time_ns: 999,
                    },
                    cgroup_id: 42,
                    dest: "52.217.1.1".parse().unwrap(),
                    dport: 443,
                    proto: Proto::Tcp,
                },
                bytes: 1_000,
                packets: 3,
            }],
            processes: vec![(
                ProcKey {
                    tgid: 100,
                    start_time_ns: 999,
                },
                ProcessMeta {
                    comm: Some("nginx".into()),
                    cmdline: Some("nginx: worker".into()),
                    container: Some(ContainerRef {
                        id: "abc".into(),
                        name: Some("web".into()),
                        pod: Some(PodRef {
                            namespace: "prod".into(),
                            name: "web-0".into(),
                            workload: Some("web".into()),
                        }),
                    }),
                },
            )],
            stats: KernelStats {
                unattributed_bytes: 7,
                ..Default::default()
            },
        }
    }

    fn round_trip(frames: &[CaptureFrame]) -> (CaptureHeader, Vec<CaptureFrame>) {
        let mut buf = Vec::new();
        let mut w = CaptureWriter::new(&mut buf, &header()).unwrap();
        for f in frames {
            w.frame(f).unwrap();
        }
        w.flush().unwrap();
        read_capture(buf.as_slice()).unwrap()
    }

    #[test]
    fn a_frame_survives_a_round_trip_unchanged() {
        let frame = CaptureFrame::from_poll(500, &poll());
        let (got_header, frames) = round_trip(std::slice::from_ref(&frame));
        assert_eq!(got_header, header());
        assert_eq!(frames, vec![frame]);
    }

    #[test]
    fn a_poll_survives_a_round_trip_unchanged() {
        let original = poll();
        let frame = CaptureFrame::from_poll(500, &original);
        let (_, frames) = round_trip(std::slice::from_ref(&frame));
        assert_eq!(frames[0].to_poll().unwrap(), original);
    }

    #[test]
    fn an_ipv6_destination_survives_a_round_trip() {
        let mut p = poll();
        p.deltas[0].id.dest = "2600:1f18::1".parse().unwrap();
        let frame = CaptureFrame::from_poll(0, &p);
        let (_, frames) = round_trip(std::slice::from_ref(&frame));
        assert_eq!(frames[0].to_poll().unwrap(), p);
    }

    #[test]
    fn every_frame_is_kept_in_order() {
        let frames: Vec<_> = (0..5)
            .map(|i| CaptureFrame::from_poll(i * 500, &Poll::default()))
            .collect();
        let (_, got) = round_trip(&frames);
        assert_eq!(
            got.iter().map(|f| f.elapsed_ms).collect::<Vec<_>>(),
            vec![0, 500, 1000, 1500, 2000]
        );
    }

    #[test]
    fn a_capture_from_a_different_format_version_is_refused_by_name() {
        let mut buf = Vec::new();
        let mut h = header();
        h.version = CAPTURE_VERSION + 1;
        CaptureWriter::new(&mut buf, &h).unwrap();
        let err = read_capture(buf.as_slice()).unwrap_err().to_string();
        assert!(err.contains("version"), "{err}");
    }

    #[test]
    fn an_empty_capture_is_refused_rather_than_read_as_zero_traffic() {
        // Reporting "no egress" for a truncated file would be a wrong answer
        // dressed as a right one.
        let err = read_capture(&b""[..]).unwrap_err().to_string();
        assert!(err.contains("empty"), "{err}");
    }

    #[test]
    fn a_malformed_frame_names_the_line_it_is_on() {
        let mut buf = Vec::new();
        {
            let mut w = CaptureWriter::new(&mut buf, &header()).unwrap();
            w.frame(&CaptureFrame::from_poll(0, &Poll::default()))
                .unwrap();
        }
        buf.extend_from_slice(b"{not json}\n");
        let err = read_capture(buf.as_slice()).unwrap_err().to_string();
        assert!(err.contains("line 3"), "{err}");
    }

    #[test]
    fn blank_lines_are_skipped_so_a_concatenated_capture_still_reads() {
        let mut buf = Vec::new();
        {
            let mut w = CaptureWriter::new(&mut buf, &header()).unwrap();
            w.frame(&CaptureFrame::from_poll(0, &Poll::default()))
                .unwrap();
        }
        buf.extend_from_slice(b"\n\n");
        assert_eq!(read_capture(buf.as_slice()).unwrap().1.len(), 1);
    }

    #[test]
    fn an_unknown_protocol_in_a_frame_is_reported_not_guessed() {
        let frame = CaptureFrame {
            elapsed_ms: 0,
            deltas: vec![DeltaRecord {
                tgid: 1,
                start_time_ns: 0,
                cgroup_id: 0,
                dest: "1.2.3.4".parse().unwrap(),
                dport: 0,
                proto: "sctp".into(),
                bytes: 1,
                packets: 1,
            }],
            processes: vec![],
            stats: StatsRecord::default(),
        };
        let err = frame.to_poll().unwrap_err().to_string();
        assert!(err.contains("sctp"), "{err}");
    }

    #[test]
    fn a_reader_from_a_newer_build_ignores_fields_it_does_not_know() {
        // Forward compatibility: adding a field must not break older readers.
        let mut buf = Vec::new();
        CaptureWriter::new(&mut buf, &header()).unwrap();
        buf.extend_from_slice(br#"{"elapsed_ms":1,"future_field":true}"#);
        buf.push(b'\n');
        let (_, frames) = read_capture(buf.as_slice()).unwrap();
        assert_eq!(frames[0].elapsed_ms, 1);
    }
}
