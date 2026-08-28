//! Replaying a recorded capture.
//!
//! This is what makes the interface and the pricing developable away from a
//! Linux host, and it makes every golden test deterministic: the same file
//! always produces the same numbers.

use std::io::BufRead;
use std::path::Path;
use std::time::Duration;

use crate::capture::{read_capture, CaptureFrame, CaptureHeader};
use crate::collector::{CollectError, Collector, CollectorInfo, Poll};

/// Replays frames from a capture, one per poll.
#[derive(Debug)]
pub struct ReplayCollector {
    header: CaptureHeader,
    frames: std::vec::IntoIter<CaptureFrame>,
    source: String,
    last_elapsed: Duration,
}

impl ReplayCollector {
    pub fn open(path: &Path) -> Result<Self, CollectError> {
        let file = std::fs::File::open(path)?;
        Self::from_reader(std::io::BufReader::new(file), &path.display().to_string())
    }

    pub fn from_reader<R: BufRead>(reader: R, source: &str) -> Result<Self, CollectError> {
        let (header, frames) = read_capture(reader)?;
        Ok(Self {
            header,
            frames: frames.into_iter(),
            source: source.to_owned(),
            last_elapsed: Duration::ZERO,
        })
    }

    #[must_use]
    pub const fn header(&self) -> &CaptureHeader {
        &self.header
    }

    /// Capture time reached by the last poll. The UI shows this rather than
    /// wall-clock, so a replayed capture reports the rates that were actually
    /// recorded instead of rates scaled by how fast it is being replayed.
    #[must_use]
    pub const fn elapsed(&self) -> Duration {
        self.last_elapsed
    }

    #[must_use]
    pub fn frames_remaining(&self) -> usize {
        self.frames.len()
    }

    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.frames.len() == 0
    }
}

impl Collector for ReplayCollector {
    fn poll(&mut self) -> Result<Poll, CollectError> {
        let Some(frame) = self.frames.next() else {
            return Ok(Poll::default());
        };
        self.last_elapsed = Duration::from_millis(frame.elapsed_ms);
        frame.to_poll()
    }

    fn info(&self) -> CollectorInfo {
        CollectorInfo {
            kind: "replay",
            detail: format!("{} ({} frames left)", self.source, self.frames.len()),
            // A capture is exact if what recorded it was. The header says which
            // backend wrote it, and that claim is carried forward rather than
            // re-asserted here.
            exact_bytes: self.header.collector == "ebpf",
        }
    }

    fn observed_duration(&self) -> Option<Duration> {
        Some(self.last_elapsed)
    }
}

#[cfg(test)]
mod tests {
    use egresscost_abi::{ProcKey, Proto};
    use egresscost_core::{FlowDelta, FlowId};

    use super::*;
    use crate::capture::{CaptureWriter, CAPTURE_VERSION};

    fn capture(frames: usize) -> Vec<u8> {
        let header = CaptureHeader {
            version: CAPTURE_VERSION,
            tool_version: "0.1.0".into(),
            collector: "ebpf".into(),
            provider: Some("aws".into()),
            region: Some("us-east-1".into()),
            availability_zone: None,
            egress_via_nat: false,
        };
        let mut buf = Vec::new();
        let mut w = CaptureWriter::new(&mut buf, &header).unwrap();
        for i in 0..frames {
            let poll = Poll {
                deltas: vec![FlowDelta {
                    id: FlowId {
                        proc: ProcKey {
                            tgid: 100,
                            start_time_ns: 1,
                        },
                        cgroup_id: 0,
                        dest: "203.0.113.9".parse().unwrap(),
                        dport: 443,
                        proto: Proto::Tcp,
                    },
                    bytes: 1_000,
                    packets: 1,
                }],
                ..Default::default()
            };
            w.frame(&CaptureFrame::from_poll(i as u64 * 500, &poll))
                .unwrap();
        }
        w.flush().unwrap();
        buf
    }

    fn open(buf: &[u8]) -> ReplayCollector {
        ReplayCollector::from_reader(buf, "test.jsonl").unwrap()
    }

    #[test]
    fn replays_each_frame_once_in_order() {
        let buf = capture(3);
        let mut r = open(&buf);
        for expected_ms in [0u64, 500, 1000] {
            let poll = r.poll().unwrap();
            assert_eq!(poll.deltas.len(), 1);
            assert_eq!(r.elapsed(), Duration::from_millis(expected_ms));
        }
    }

    #[test]
    fn a_finished_capture_polls_empty_rather_than_erroring() {
        let buf = capture(1);
        let mut r = open(&buf);
        r.poll().unwrap();
        assert!(r.is_finished());
        assert_eq!(r.poll().unwrap(), Poll::default());
    }

    #[test]
    fn elapsed_follows_capture_time_not_replay_speed() {
        // Replaying a ten-minute capture in one second must still report the
        // rates that were recorded, not rates six hundred times too large.
        let buf = capture(2);
        let mut r = open(&buf);
        r.poll().unwrap();
        r.poll().unwrap();
        assert_eq!(r.elapsed(), Duration::from_millis(500));
    }

    #[test]
    fn a_replay_reports_capture_time_through_the_trait() {
        // The interactive view reads this rather than a wall clock. Getting it
        // wrong scales every rate on screen by how fast the file is read.
        let buf = capture(3);
        let mut r = open(&buf);
        assert_eq!(r.observed_duration(), Some(Duration::ZERO));
        r.poll().unwrap();
        r.poll().unwrap();
        assert_eq!(r.observed_duration(), Some(Duration::from_millis(500)));
    }

    #[test]
    fn a_live_backend_has_no_observed_duration_of_its_own() {
        use crate::mock::MockCollector;
        assert_eq!(MockCollector::new(Vec::new()).observed_duration(), None);
    }

    #[test]
    fn the_header_travels_with_the_capture() {
        let buf = capture(1);
        let r = open(&buf);
        assert_eq!(r.header().region.as_deref(), Some("us-east-1"));
        assert_eq!(r.header().provider.as_deref(), Some("aws"));
    }

    #[test]
    fn a_replay_reports_itself_as_a_replay() {
        let buf = capture(1);
        let info = open(&buf).info();
        assert_eq!(info.kind, "replay");
        assert!(info.detail.contains("test.jsonl"));
    }

    #[test]
    fn a_capture_recorded_by_an_approximate_backend_stays_approximate() {
        let mut buf = capture(1);
        let replaced = String::from_utf8(buf.clone())
            .unwrap()
            .replace(r#""collector":"ebpf""#, r#""collector":"guesswork""#);
        buf = replaced.into_bytes();
        assert!(!open(&buf).info().exact_bytes);
    }
}
