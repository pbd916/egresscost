//! Egress path classification and cost computation.

pub mod model;
pub mod money;
pub mod path;
pub mod staleness;
pub mod table;

pub use model::{Confidence, CostModel, FlowCost};
pub use money::{BillingUnit, Money, ParseMoneyError, Rate};
pub use path::{AzMap, Classifier, HostIdentity, PathClass};
pub use staleness::age_in_days;
pub use table::{PriceTable, PriceTableError, TableMeta};
