//! HTTPS records (docs/design/https-svcb.md).

use crate::check::{Context, Verdict, skipped};

/// Skipped until a caller of the public API can tell whether the records
/// were read.
pub(crate) async fn observed(_: &Context<'_>) -> Verdict {
    skipped("euripos's public API does not show whether HTTPS records were read (#15 uses them)")
}
