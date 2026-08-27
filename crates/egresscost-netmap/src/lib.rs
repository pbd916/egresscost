//! Longest-prefix resolution of an IP address to a cloud provider, region and
//! service.
//!
//! Cloud providers publish their address space as overlapping prefix lists: AWS
//! advertises a wide `AMAZON` supernet and narrower per-service prefixes inside
//! it. Only longest-prefix-match gives the useful answer, so that is what this
//! implements.

pub mod prefix;
pub mod resolver;
pub mod table;

pub use prefix::Prefix;
pub use resolver::{Destination, NetMap, NetMapBuilder, Provider};
pub use table::{decode, encode, Row, TableError, FORMAT_VERSION};
