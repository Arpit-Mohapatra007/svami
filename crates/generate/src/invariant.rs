//! Stage 3 of the fused live-oracle port (design note Tier 2): the
//! dispatch-target-set invariant, continuously widened across the live
//! campaign.

use std::collections::BTreeSet;

/// The dispatch-target-set invariant (state-machine-desync / auth-bypass
/// once reachable, CWE-444/662/287/288): the set of distinct
/// register-indirect branch targets observed at one dispatch site
/// (`harness::FuzzExecutor`'s `dispatch_targets`), mined from calibration
/// seeds and continuously widened during the live campaign.
#[derive(Default)]
pub struct LiveDispatchSet {
    targets: BTreeSet<u64>,
}

impl LiveDispatchSet {
    /// Calibration phase: absorb a clean seed's target unconditionally, no
    /// violation check -- this is what establishes the initial invariant.
    pub fn observe_seed(&mut self, target: u64) {
        self.targets.insert(target);
    }

    /// Live campaign phase: true if `target` was never seen at this site
    /// before (seed or live) -- `BTreeSet::insert` returns true exactly on a
    /// new insertion, which is also the widening step, so one call does
    /// both. A brand-new site with no prior observation at all (no
    /// calibration seed ever reached it) establishes its baseline on this
    /// call instead of flagging it.
    pub fn check_and_absorb(&mut self, target: u64) -> bool {
        if self.targets.is_empty() {
            self.targets.insert(target);
            return false;
        }
        self.targets.insert(target)
    }
}
