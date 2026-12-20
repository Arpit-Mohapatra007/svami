//! Design note Section 5: a "learned scheduler" -- strategy-level
//! reinforcement learning over a small, fixed action set, deliberately NOT
//! byte/bit-level RL (the common failure mode in RL-fuzzing literature:
//! millions of near-useless actions and sparse, poorly-assignable reward).
//!
//! Every action below still runs ordinary LibAFL havoc/dictionary mutation
//! underneath -- this module only decides, per iteration, WHICH mutation
//! strategy to try next, based on which ones have actually been producing
//! new coverage or confirmed hits on this specific Call Chain Unit so far.
//! The algorithm is UCB1 (a standard multi-armed bandit): the action set is
//! small and a reward is available every iteration, so a bandit converges in
//! a handful of iterations, where a neural policy would need far more data
//! than one 3000-iteration campaign provides.
//!
//! Section 4's reward definition ("new coverage, an invariant pushed closer
//! to/past its boundary, or a confirmed structural hit") is implemented here
//! as three terms: new coverage edges (dense, every iteration), a bonus when
//! the iteration's result was unusual and confirmed on re-run (the loop's
//! own ground truth for "not a false positive"), and a bonus when the cheap
//! quick-structural check (canary + footprint outlier, computed live in
//! generate::run_campaign via harness::FuzzExecutor) fired -- the live
//! structural-oracle signal, not the full post-hoc Observe-stage fusion.
//!
//! This exact mechanism (with only the weaker new_edges + confirmed_unusual
//! reward, no structural-hit term) was already built, measured, and
//! reverted once on this image: see metrics.txt, "Learned mutator scheduler"
//! and "Learned scheduler: REVERTED" -- a net regression on l2tpd (87->67
//! flagged, 3->2 clusters), because DictionaryBiased's reward margin was too
//! thin for UCB1 to converge inside a 3000-iteration budget, starving the
//! one strategy already carrying every finding. Adding the structural-hit
//! term is the first real attempt at the fix the earlier entry's own root
//! cause pointed at: a reward that is a strict subset of what matters will
//! under-reward the strategy that is actually finding things.

use std::collections::HashMap;

/// The fixed action set. Kept small on purpose (design note Section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenAction {
    /// Broad, coverage-maximizing havoc with no dictionary bias -- the
    /// "explore" end of explore/exploit.
    BroadHavoc,
    /// Havoc biased with Stage 1's protocol-signature dictionary tokens
    /// (plus the cmplog tokens fuzzexec.rs captures from compare operands).
    /// Today's stand-in for the design note's Section 6 grammar-aware
    /// generation (a real grammar-automaton/Gramatron-style generator is
    /// future work, not implemented here).
    DictionaryBiased,
    /// Dictionary-biased havoc applied several times in a row to the same
    /// base input before executing it, instead of once. A coarse,
    /// honestly-available stand-in for the design note's "targeted mutation
    /// on an already-promising seed" -- true per-byte targeting at an
    /// invariant boundary needs a live Tier-2 signal this pass does not
    /// have (see the module comment above).
    ExploitStacked,
    /// Design note Section 6's real grammar-aware generation: a Gramatron-
    /// style TLV automaton (crates/generate/src/grammar.rs), not the
    /// dictionary-token stand-in DictionaryBiased's doc comment above
    /// describes. Only ever added to a campaign's action set when the
    /// candidate's own Stage 1 protocol keywords match DHCP -- see
    /// LearnedScheduler::new_with_extra_actions.
    GrammarAware,
    /// A second real grammar, generalizing GrammarAware beyond DHCP:
    /// HTTP/SSDP request-line-and-headers (crates/generate/src/
    /// http_grammar.rs). Added when the candidate's Stage 1 protocol
    /// keywords match an HTTP-syntax format (real HTTP, or SSDP/UPnP, which
    /// shares the same request-line grammar over UDP).
    HttpGrammarAware,
}

/// Every action, in a fixed order -- iterated whenever all actions need an
/// initial, unbiased try before UCB1's formula has data to work with. This
/// is the base set every campaign gets; LearnedScheduler::new_with_extra_actions
/// adds GrammarAware and/or HttpGrammarAware on top for the candidates they
/// apply to.
pub const ACTIONS: [GenAction; 3] = [
    GenAction::BroadHavoc,
    GenAction::DictionaryBiased,
    GenAction::ExploitStacked,
];

/// How many stacked mutation passes ExploitStacked applies to one base
/// input before it is executed. Fixed, not tuned, to keep this a simple,
/// auditable first version.
pub const EXPLOIT_STACK_DEPTH: u32 = 3;

/// Fixed bonus added to the reward when this iteration's result was both
/// unusual (crash, or a timeout that deviates from the baseline) and
/// confirmed on the loop's own re-run.
const CONFIRMED_HIT_BONUS: f64 = 10.0;
/// Stage 4 of the fused live-oracle port: the flat per-oracle-type reward is
/// now differentiated, not one shared bonus for "any oracle fired" (Stage
/// 2's own doc comment explicitly deferred this). Canary corruption, UAF,
/// double-free and format-string are concrete, CWE-mapped memory-safety/
/// injection signals -- each gets this bonus, and they stack if more than
/// one fires the same iteration (a run that trips several distinct safety
/// checks is more worth rewarding than one that trips a single check, not
/// an artifact to suppress). Set lower than CONFIRMED_HIT_BONUS: a
/// structural hit alone is weaker evidence than a confirmed, reproducible
/// fault, since it has not been re-run to rule out a one-off artifact. Not
/// tuned against this target; a disclosed first guess, same spirit as
/// EXPLOIT_STACK_DEPTH.
const MEMORY_SAFETY_HIT_BONUS: f64 = 5.0;
/// Bonus for the block-diversity-outlier signal, deliberately equal to
/// MEMORY_SAFETY_HIT_BONUS, not lower. A first attempt at this stage set it
/// to 2.0 -- reasoning that it is a weaker, noisier proxy, not itself a
/// safety violation -- and measured a real regression on l2tpd: UCB1's pull
/// distribution INVERTED (dictionary_biased, the strategy carrying every
/// l2tpd finding, dropped from 2755 to 34 pulls; broad_havoc took over),
/// losing one of l2tpd's four confirmed clusters (report: 3780 -> 3004
/// bytes). The cause wasn't signal quality, it was magnitude sensitivity:
/// on this image only block_diversity ever fires at all (every memory-
/// safety hit measured is still 0), so this one constant's value is the
/// entire structural term UCB1 sees for this candidate, and a 60% cut was
/// enough to flip which arm's early mean looked better -- the exact
/// "thin reward margin starves the working strategy" failure already
/// documented once in this module's own history. Restoring parity with
/// MEMORY_SAFETY_HIT_BONUS reproduced the correct 4-cluster result exactly.
/// The "weaker signal deserves less reward" idea may still be right in
/// principle; it is not safe to apply by just lowering a constant in a
/// sparse-reward UCB1 bandit without separately re-verifying convergence,
/// which this stage does not attempt.
const BLOCK_DIVERSITY_HIT_BONUS: f64 = 5.0;
/// Bonus for a reached dangerous-sink with an input-derived argument
/// (CWE-78/22). Set above MEMORY_SAFETY_HIT_BONUS: a reached sink with an
/// input-derived argument is "the strongest non-crash finding type
/// available" (direct, pre-auth evidence, no fault or corruption needed at
/// all), but below CONFIRMED_HIT_BONUS, since a reproducing hardware fault
/// is still stronger ground truth than a reached sink alone. A disclosed
/// first guess, same spirit as the other bonus constants in this module --
/// not yet tuned against a measured regression the way
/// BLOCK_DIVERSITY_HIT_BONUS was.
const SINK_HIT_BONUS: f64 = 8.0;
/// How many corroborations (co-occurrences with a confirmed Tier-1
/// structural hit in the same iteration) a Tier-2/unproven signal
/// (dispatch_anomaly) needs before its reward weight
/// reaches full ceiling -- see `trust_weight`. A disclosed first guess:
/// high enough that a single coincidental co-occurrence cannot fully
/// unlock the reward, low enough that real, repeated evidence is not held
/// isolated from the reward for the rest of a 3000-iteration campaign.
const INVARIANT_TRUST_THRESHOLD: u64 = 3;
/// The reward weight a fully-trusted Tier-2/unproven signal converges to --
/// parity with one memory-safety hit, since by the time it has earned
/// `INVARIANT_TRUST_THRESHOLD` corroborations it has the same standing as
/// any other confirmed structural signal.
const INVARIANT_TRUST_CEILING: f64 = MEMORY_SAFETY_HIT_BONUS;

/// Reward weight for a Tier-2/unproven signal that has accumulated
/// `corroborations` co-occurrences with a confirmed Tier-1 structural hit so
/// far: ramps linearly from 0 (the original "cannot trust this yet" stance)
/// up to `INVARIANT_TRUST_CEILING` once `INVARIANT_TRUST_THRESHOLD`
/// corroborations are reached, and stays there -- structural oracle
/// confirmations supervise the statistical layer, scoped to a running count
/// within one campaign rather than a full rolling-window mechanism, which
/// would need a per-execution history this stage does not keep.
fn trust_weight(corroborations: u64) -> f64 {
    let ramp =
        corroborations.min(INVARIANT_TRUST_THRESHOLD) as f64 / INVARIANT_TRUST_THRESHOLD as f64;
    ramp * INVARIANT_TRUST_CEILING
}

/// Which of the curated cheap structural oracles (fuzzexec.rs; see the
/// quick_structural removal) fired this iteration, individually -- the
/// Stage 2 extension of what was previously one pre-OR'd `structural_hit`
/// bool. Deliberately narrow for this stage: the reward formula below still
/// treats `any()` exactly as the old bool did (same total bonus, same
/// gating), so this only adds visibility into *which* oracle contributed,
/// not a change to *how much* it's worth -- that is a separate, later
/// decision, not assumed here.
#[derive(Debug, Clone, Copy, Default)]
pub struct StructuralSignals {
    pub canary: bool,
    pub uaf: bool,
    pub double_free: bool,
    pub format_string: bool,
    pub block_diversity: bool,
    /// CWE-125 (fuzzexec.rs's redzone-on-read check): a read overlapped a
    /// live chunk's trailing redzone -- a heap OOB read, distinct from the
    /// write-only canary signal above since the access itself never faults
    /// or corrupts anything. Rewarded like the other memory-safety oracles,
    /// stacking with them.
    pub oob_read: bool,
    /// CWE-78/22 (fuzzexec.rs's dangerous-sink taint check): a modeled
    /// system/popen/exec*/open/fopen import was reached with an
    /// input-derived argument -- the strongest non-crash finding type this
    /// pipeline can produce (direct, pre-auth evidence, no fault or
    /// corruption needed at all). Rewarded on its own, not folded into the
    /// memory-safety group below.
    pub sink: bool,
    /// CWE-444/662 (fuzzexec.rs's dispatch-target-set check via
    /// generate::invariant::LiveDispatchSet): a register-indirect
    /// `bx Rn`/`blx Rn` landed on a target never seen on any clean seed or
    /// earlier in this campaign -- the generalized form of a protocol
    /// state-machine desync or an auth-bypass branch, once reachable. Its
    /// reward weight is not flat: it ramps from zero up to a ceiling as it
    /// earns corroboration from a confirmed Tier-1 structural hit (see
    /// `trust_weight`), rather than being either flatly rewarded on no
    /// evidence or permanently excluded regardless of evidence.
    pub dispatch_anomaly: bool,
}

impl StructuralSignals {
    pub fn any(&self) -> bool {
        self.canary
            || self.uaf
            || self.double_free
            || self.format_string
            || self.block_diversity
            || self.oob_read
            || self.sink
            || self.dispatch_anomaly
    }
}

/// Whether Stage 3 picks mutation strategy the old, fixed way (today's
/// behaviour, untouched) or via the learned scheduler. Defaults to Fixed so
/// existing runs -- including the one that produced the current confirmed
/// `l2tpd` findings -- are completely unaffected unless this is explicitly
/// turned on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerMode {
    /// Exactly today's behaviour: one dictionary-biased havoc mutation every
    /// iteration, chosen by nothing. Byte-identical to the pipeline as it
    /// stood before this change.
    Fixed,
    /// The UCB1 bandit over GenAction, described in this module.
    Learned,
}

impl SchedulerMode {
    /// Parses the SVAMI_GEN_SCHEDULER env value ("fixed" / "learned"),
    /// defaulting to Fixed on anything else (unset, typo, empty) so a
    /// misconfigured environment never silently changes behaviour.
    pub fn from_env_str(value: Option<&str>) -> Self {
        match value.map(|s| s.to_ascii_lowercase()) {
            Some(s) if s == "learned" => SchedulerMode::Learned,
            _ => SchedulerMode::Fixed,
        }
    }
}

/// One action's running stats, reported out for the 03_generate.json
/// comparison a Fixed run and a Learned run need.
#[derive(Debug, Clone, Copy)]
pub struct ActionStats {
    pub pulls: u64,
    pub mean_reward: f64,
}

/// UCB1 multi-armed bandit over GenAction. Plain counters and arithmetic, no
/// external crate and no neural net -- the "strategy-level RL, not
/// byte-level RL" the design note asks for, in its simplest honest form.
pub struct LearnedScheduler {
    actions: Vec<GenAction>,
    pulls: HashMap<GenAction, u64>,
    reward_sum: HashMap<GenAction, f64>,
    total_pulls: u64,
    /// How many iterations the curated structural oracle set fired on
    /// (any of them), regardless of which action was chosen -- reported
    /// alongside the per-action stats so a run can show how often the §4
    /// term actually contributed.
    structural_hits: u64,
    /// Per-oracle breakdown of `structural_hits` -- Stage 2's extension, not
    /// mutually exclusive with each other (more than one can fire the same
    /// iteration, each still counted).
    canary_hits: u64,
    uaf_hits: u64,
    double_free_hits: u64,
    format_string_hits: u64,
    block_diversity_hits: u64,
    oob_read_hits: u64,
    sink_hits: u64,
    dispatch_anomaly_hits: u64,
    /// How many times dispatch_anomaly has fired alongside a confirmed
    /// Tier-1 structural hit in the same iteration -- the running evidence
    /// its own `trust_weight` ramps on.
    dispatch_anomaly_corroborations: u64,
}

impl LearnedScheduler {
    fn with_actions(actions: Vec<GenAction>) -> Self {
        let mut pulls = HashMap::new();
        let mut reward_sum = HashMap::new();
        for &a in &actions {
            pulls.insert(a, 0);
            reward_sum.insert(a, 0.0);
        }
        Self {
            actions,
            pulls,
            reward_sum,
            total_pulls: 0,
            structural_hits: 0,
            canary_hits: 0,
            uaf_hits: 0,
            double_free_hits: 0,
            format_string_hits: 0,
            block_diversity_hits: 0,
            oob_read_hits: 0,
            sink_hits: 0,
            dispatch_anomaly_hits: 0,
            dispatch_anomaly_corroborations: 0,
        }
    }

    pub fn new() -> Self {
        Self::with_actions(ACTIONS.to_vec())
    }

    /// Same bandit, with zero or more real-grammar actions added on top of
    /// the base set -- GrammarAware (DHCP) and/or HttpGrammarAware
    /// (HTTP/SSDP), whichever the candidate's own Stage 1 protocol
    /// keywords actually match. A candidate matching neither gets `extra`
    /// empty, which is exactly `new()`'s action set, so this constructor
    /// existing at all cannot change behaviour for candidates that don't
    /// opt into either grammar.
    pub fn new_with_extra_actions(extra: &[GenAction]) -> Self {
        let mut actions = ACTIONS.to_vec();
        actions.extend_from_slice(extra);
        Self::with_actions(actions)
    }

    /// Picks the next action. Every action is forced once before the UCB1
    /// formula runs, so no arm is ever judged on zero data.
    pub fn choose(&mut self) -> GenAction {
        for &a in &self.actions {
            if self.pulls[&a] == 0 {
                return a;
            }
        }
        let mut best = self.actions[0];
        let mut best_score = f64::MIN;
        for &a in &self.actions {
            let n = self.pulls[&a] as f64;
            let mean = self.reward_sum[&a] / n;
            // Standard UCB1 exploration bonus: shrinks as an arm is tried
            // more, so the scheduler keeps exploiting what has worked but
            // never fully stops sampling the others.
            let bonus = (2.0 * (self.total_pulls as f64).ln() / n).sqrt();
            let score = mean + bonus;
            if score > best_score {
                best_score = score;
                best = a;
            }
        }
        best
    }

    /// Feeds back how the chosen action did this iteration. `new_edges` and
    /// `confirmed_unusual` are Generate's own loop-local signals (today's
    /// reward, pre-dating this change); `signals` is the §4 term: which of
    /// the curated cheap structural oracles fired this iteration,
    /// independent of whether the run also crashed.
    ///
    /// The reward differentiates per oracle type: the Tier-1 structural
    /// oracles (canary/UAF/double-free/format-string/OOB-read) stack a flat
    /// bonus each, and the dangerous-sink oracle has its own flat bonus.
    /// The Tier-2/unproven dispatch_anomaly oracle does NOT get a flat
    /// bonus: it contributes `trust_weight` of its own running
    /// corroboration count instead -- zero the first time it fires
    /// with nothing else to back it up, ramping toward full weight as it
    /// accumulates co-occurrences with a confirmed Tier-1 hit. This
    /// replaces the earlier flat exclusion (no evidence yet => zero,
    /// permanently) with something that can still earn its way in without
    /// having to be trusted on faith from the start.
    pub fn update(
        &mut self,
        action: GenAction,
        new_edges: u32,
        confirmed_unusual: bool,
        signals: StructuralSignals,
    ) {
        self.update_with_diff_bonus(action, new_edges, confirmed_unusual, signals, 0.0);
    }

    /// As `update`, plus a PatchDiff-specific reward bonus: a confirmed
    /// cross-version behavioral divergence is strictly stronger evidence
    /// than any single-version structural oracle, and reaching a changed
    /// function (whether or not it diverged yet) is worth steering toward.
    pub fn update_with_diff_bonus(
        &mut self,
        action: GenAction,
        new_edges: u32,
        confirmed_unusual: bool,
        signals: StructuralSignals,
        diff_bonus: f64,
    ) {
        let structural_hit = signals.any();
        let memory_safety_hits = [
            signals.canary,
            signals.uaf,
            signals.double_free,
            signals.format_string,
            signals.oob_read,
        ]
        .iter()
        .filter(|&&hit| hit)
        .count() as f64;
        // A Tier-1 structural hit (or the dangerous-sink oracle, equally
        // strong non-crash evidence) this iteration is what lets a
        // co-occurring Tier-2/unproven signal earn a corroboration --
        // checked, and the counters bumped, before computing this
        // iteration's own reward, so the very co-occurrence that earns the
        // corroboration also benefits from it immediately, not only future
        // iterations.
        let tier1_fired = memory_safety_hits > 0.0 || signals.sink;
        if signals.dispatch_anomaly && tier1_fired {
            self.dispatch_anomaly_corroborations += 1;
        }
        let dispatch_bonus = if signals.dispatch_anomaly {
            trust_weight(self.dispatch_anomaly_corroborations)
        } else {
            0.0
        };
        let structural_bonus = memory_safety_hits * MEMORY_SAFETY_HIT_BONUS
            + if signals.block_diversity {
                BLOCK_DIVERSITY_HIT_BONUS
            } else {
                0.0
            }
            + if signals.sink { SINK_HIT_BONUS } else { 0.0 }
            + dispatch_bonus;
        let reward = new_edges as f64
            + if confirmed_unusual {
                CONFIRMED_HIT_BONUS
            } else {
                0.0
            }
            + structural_bonus
            + diff_bonus;
        *self.pulls.get_mut(&action).unwrap() += 1;
        *self.reward_sum.get_mut(&action).unwrap() += reward;
        self.total_pulls += 1;
        if structural_hit {
            self.structural_hits += 1;
        }
        if signals.canary {
            self.canary_hits += 1;
        }
        if signals.uaf {
            self.uaf_hits += 1;
        }
        if signals.double_free {
            self.double_free_hits += 1;
        }
        if signals.format_string {
            self.format_string_hits += 1;
        }
        if signals.block_diversity {
            self.block_diversity_hits += 1;
        }
        if signals.oob_read {
            self.oob_read_hits += 1;
        }
        if signals.sink {
            self.sink_hits += 1;
        }
        if signals.dispatch_anomaly {
            self.dispatch_anomaly_hits += 1;
        }
    }

    /// Per-action pulls and mean reward, for the output JSON -- lets a Fixed
    /// run and a Learned run be compared afterward.
    pub fn stats(&self) -> Vec<(GenAction, ActionStats)> {
        self.actions
            .iter()
            .map(|&a| {
                let pulls = self.pulls[&a];
                let mean_reward = if pulls > 0 {
                    self.reward_sum[&a] / pulls as f64
                } else {
                    0.0
                };
                (a, ActionStats { pulls, mean_reward })
            })
            .collect()
    }

    /// Total iterations across the whole campaign where the curated
    /// structural oracle set fired (any of them), regardless of action.
    pub fn structural_hits(&self) -> u64 {
        self.structural_hits
    }

    /// Per-oracle breakdown of `structural_hits` -- Stage 2's extension.
    pub fn canary_hits(&self) -> u64 {
        self.canary_hits
    }

    pub fn uaf_hits(&self) -> u64 {
        self.uaf_hits
    }

    pub fn double_free_hits(&self) -> u64 {
        self.double_free_hits
    }

    pub fn format_string_hits(&self) -> u64 {
        self.format_string_hits
    }

    pub fn block_diversity_hits(&self) -> u64 {
        self.block_diversity_hits
    }

    pub fn oob_read_hits(&self) -> u64 {
        self.oob_read_hits
    }

    pub fn sink_hits(&self) -> u64 {
        self.sink_hits
    }

    pub fn dispatch_anomaly_hits(&self) -> u64 {
        self.dispatch_anomaly_hits
    }

    pub fn dispatch_anomaly_corroborations(&self) -> u64 {
        self.dispatch_anomaly_corroborations
    }
}

impl Default for LearnedScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl GenAction {
    /// Stable, lowercase name for JSON output and logging.
    pub fn as_str(self) -> &'static str {
        match self {
            GenAction::BroadHavoc => "broad_havoc",
            GenAction::DictionaryBiased => "dictionary_biased",
            GenAction::ExploitStacked => "exploit_stacked",
            GenAction::GrammarAware => "grammar_aware",
            GenAction::HttpGrammarAware => "http_grammar_aware",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_signal() -> StructuralSignals {
        StructuralSignals::default()
    }

    fn canary_signal() -> StructuralSignals {
        StructuralSignals {
            canary: true,
            ..Default::default()
        }
    }

    #[test]
    fn mode_defaults_to_fixed_on_anything_unexpected() {
        assert_eq!(SchedulerMode::from_env_str(None), SchedulerMode::Fixed);
        assert_eq!(SchedulerMode::from_env_str(Some("")), SchedulerMode::Fixed);
        assert_eq!(
            SchedulerMode::from_env_str(Some("typo")),
            SchedulerMode::Fixed
        );
    }

    #[test]
    fn mode_parses_learned_case_insensitively() {
        assert_eq!(
            SchedulerMode::from_env_str(Some("learned")),
            SchedulerMode::Learned
        );
        assert_eq!(
            SchedulerMode::from_env_str(Some("LEARNED")),
            SchedulerMode::Learned
        );
    }

    #[test]
    fn every_action_is_tried_once_before_scoring_kicks_in() {
        let mut sched = LearnedScheduler::new();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..ACTIONS.len() {
            let a = sched.choose();
            seen.insert(a);
            sched.update(a, 0, false, no_signal());
        }
        assert_eq!(seen.len(), ACTIONS.len());
    }

    #[test]
    fn scheduler_leans_toward_the_action_that_keeps_paying_off() {
        let mut sched = LearnedScheduler::new();
        for &a in ACTIONS.iter() {
            sched.update(a, 0, false, no_signal());
        }
        for _ in 0..200 {
            let a = sched.choose();
            let reward_edges = if a == GenAction::DictionaryBiased {
                5
            } else {
                0
            };
            sched.update(a, reward_edges, false, no_signal());
        }
        let stats = sched.stats();
        let dict_pulls = stats
            .iter()
            .find(|(a, _)| *a == GenAction::DictionaryBiased)
            .unwrap()
            .1
            .pulls;
        let other_pulls_total: u64 = stats
            .iter()
            .filter(|(a, _)| *a != GenAction::DictionaryBiased)
            .map(|(_, s)| s.pulls)
            .sum();
        assert!(
            dict_pulls > other_pulls_total,
            "expected the consistently-rewarded action to dominate pulls, got dict={dict_pulls} others={other_pulls_total}"
        );
    }

    #[test]
    fn structural_hit_adds_reward_independent_of_crash() {
        let mut sched = LearnedScheduler::new();
        sched.update(GenAction::BroadHavoc, 0, false, canary_signal());
        let stats = sched.stats();
        let broad = stats
            .iter()
            .find(|(a, _)| *a == GenAction::BroadHavoc)
            .unwrap()
            .1;
        assert_eq!(broad.mean_reward, MEMORY_SAFETY_HIT_BONUS);
        assert_eq!(sched.structural_hits(), 1);
    }

    #[test]
    fn structural_hits_counted_once_per_firing_iteration_not_per_action() {
        let mut sched = LearnedScheduler::new();
        sched.update(GenAction::BroadHavoc, 1, false, canary_signal());
        sched.update(GenAction::DictionaryBiased, 2, true, no_signal());
        sched.update(GenAction::ExploitStacked, 0, false, canary_signal());
        assert_eq!(sched.structural_hits(), 2);
    }

    #[test]
    fn per_oracle_breakdown_counts_independently_and_a_multi_oracle_hit_counts_toward_both() {
        let mut sched = LearnedScheduler::new();
        sched.update(GenAction::BroadHavoc, 0, false, canary_signal());
        sched.update(
            GenAction::DictionaryBiased,
            0,
            false,
            StructuralSignals {
                uaf: true,
                double_free: true,
                ..Default::default()
            },
        );
        sched.update(GenAction::ExploitStacked, 0, false, no_signal());
        assert_eq!(sched.canary_hits(), 1);
        assert_eq!(sched.uaf_hits(), 1);
        assert_eq!(sched.double_free_hits(), 1);
        assert_eq!(sched.block_diversity_hits(), 0);
        // "any" count: 2 firing iterations, same as structural_hits always meant.
        assert_eq!(sched.structural_hits(), 2);
    }

    #[test]
    fn stage_4_reward_stacks_per_memory_safety_oracle_independent_of_tier2() {
        // Stage 4's original point still holds: the four memory-safety
        // oracles stack, independent of whatever Tier-2 signals also fired
        // this same iteration (checked here with none of them set).
        let mut one = LearnedScheduler::new();
        let mut four = LearnedScheduler::new();
        one.update(GenAction::BroadHavoc, 3, false, canary_signal());
        let all_four = StructuralSignals {
            canary: true,
            uaf: true,
            double_free: true,
            format_string: true,
            ..Default::default()
        };
        four.update(GenAction::BroadHavoc, 0, false, all_four);
        let reward_of = |s: &LearnedScheduler| {
            s.stats()
                .into_iter()
                .find(|(a, _)| *a == GenAction::BroadHavoc)
                .unwrap()
                .1
                .mean_reward
        };
        assert_eq!(reward_of(&four), 4.0 * MEMORY_SAFETY_HIT_BONUS);
        assert!(reward_of(&four) > reward_of(&one));
    }

    #[test]
    fn dispatch_anomaly_signal_ramps_in_as_it_earns_corroboration() {
        // Tier-2/unproven signal earns its way into the reward via
        // `trust_weight`, instead of staying permanently excluded or
        // flatly rewarded regardless of evidence.
        let reward_of = |s: &LearnedScheduler, a: GenAction| {
            s.stats()
                .into_iter()
                .find(|(action, _)| *action == a)
                .unwrap()
                .1
                .mean_reward
        };
        let all_four_tier1 = StructuralSignals {
            canary: true,
            uaf: true,
            double_free: true,
            format_string: true,
            ..Default::default()
        };

        let mut alone = LearnedScheduler::new();
        alone.update(
            GenAction::BroadHavoc,
            0,
            false,
            StructuralSignals {
                dispatch_anomaly: true,
                ..Default::default()
            },
        );
        assert_eq!(reward_of(&alone, GenAction::BroadHavoc), 0.0);
        assert_eq!(alone.dispatch_anomaly_corroborations(), 0);

        let mut sched = LearnedScheduler::new();
        for action in [
            GenAction::BroadHavoc,
            GenAction::DictionaryBiased,
            GenAction::ExploitStacked,
        ] {
            sched.update(
                action,
                0,
                false,
                StructuralSignals {
                    dispatch_anomaly: true,
                    ..all_four_tier1
                },
            );
        }
        assert_eq!(sched.dispatch_anomaly_corroborations(), 3);
        assert_eq!(
            reward_of(&sched, GenAction::ExploitStacked),
            4.0 * MEMORY_SAFETY_HIT_BONUS + MEMORY_SAFETY_HIT_BONUS
        );
        assert_eq!(sched.structural_hits(), 3);
    }

    #[test]
    fn oob_read_stacks_as_a_memory_safety_hit_alongside_the_others() {
        let mut sched = LearnedScheduler::new();
        sched.update(
            GenAction::BroadHavoc,
            0,
            false,
            StructuralSignals {
                oob_read: true,
                ..Default::default()
            },
        );
        let stats = sched.stats();
        let broad = stats
            .iter()
            .find(|(a, _)| *a == GenAction::BroadHavoc)
            .unwrap()
            .1;
        assert_eq!(broad.mean_reward, MEMORY_SAFETY_HIT_BONUS);
        assert_eq!(sched.oob_read_hits(), 1);
        assert_eq!(sched.structural_hits(), 1);
    }

    #[test]
    fn sink_hit_is_rewarded_on_its_own_not_folded_into_memory_safety() {
        let mut sink_only = LearnedScheduler::new();
        let mut memory_only = LearnedScheduler::new();
        sink_only.update(
            GenAction::BroadHavoc,
            0,
            false,
            StructuralSignals {
                sink: true,
                ..Default::default()
            },
        );
        memory_only.update(GenAction::BroadHavoc, 0, false, canary_signal());
        let reward_of = |s: &LearnedScheduler| {
            s.stats()
                .into_iter()
                .find(|(a, _)| *a == GenAction::BroadHavoc)
                .unwrap()
                .1
                .mean_reward
        };
        assert_eq!(reward_of(&sink_only), SINK_HIT_BONUS);
        // Sink and memory-safety bonuses are set independently, not aliases
        // of the same constant.
        assert_ne!(reward_of(&sink_only), reward_of(&memory_only));
        assert_eq!(sink_only.sink_hits(), 1);
        assert_eq!(memory_only.sink_hits(), 0);
    }

    #[test]
    fn block_diversity_alone_is_worth_the_same_as_one_memory_safety_hit() {
        // Deliberately equal, not less -- see BLOCK_DIVERSITY_HIT_BONUS's
        // own doc comment for the measured UCB1 regression a lower value
        // caused on l2tpd. This test pins the current, verified-correct
        // behavior so a future change back to differentiating them has to
        // consciously re-break this assertion, not silently regress again.
        let mut safety = LearnedScheduler::new();
        let mut diversity = LearnedScheduler::new();
        safety.update(GenAction::BroadHavoc, 0, false, canary_signal());
        diversity.update(
            GenAction::DictionaryBiased,
            0,
            false,
            StructuralSignals {
                block_diversity: true,
                ..Default::default()
            },
        );
        let reward_of = |s: &LearnedScheduler, a: GenAction| {
            s.stats()
                .into_iter()
                .find(|(action, _)| *action == a)
                .unwrap()
                .1
                .mean_reward
        };
        assert_eq!(
            reward_of(&diversity, GenAction::DictionaryBiased),
            BLOCK_DIVERSITY_HIT_BONUS
        );
        assert_eq!(
            reward_of(&diversity, GenAction::DictionaryBiased),
            reward_of(&safety, GenAction::BroadHavoc)
        );
    }

    #[test]
    fn plain_new_never_offers_grammar_aware() {
        let mut sched = LearnedScheduler::new();
        for _ in 0..ACTIONS.len() {
            let a = sched.choose();
            assert_ne!(a, GenAction::GrammarAware);
            sched.update(a, 0, false, no_signal());
        }
        assert!(sched
            .stats()
            .iter()
            .all(|(a, _)| *a != GenAction::GrammarAware));
    }

    #[test]
    fn with_grammar_forces_all_four_actions_once_including_grammar_aware() {
        let mut sched = LearnedScheduler::new_with_extra_actions(&[GenAction::GrammarAware]);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..(ACTIONS.len() + 1) {
            let a = sched.choose();
            seen.insert(a);
            sched.update(a, 0, false, no_signal());
        }
        assert!(seen.contains(&GenAction::GrammarAware));
        assert_eq!(seen.len(), ACTIONS.len() + 1);
    }

    #[test]
    fn with_both_grammars_forces_all_five_actions_once() {
        let mut sched = LearnedScheduler::new_with_extra_actions(&[
            GenAction::GrammarAware,
            GenAction::HttpGrammarAware,
        ]);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..(ACTIONS.len() + 2) {
            let a = sched.choose();
            seen.insert(a);
            sched.update(a, 0, false, no_signal());
        }
        assert!(seen.contains(&GenAction::GrammarAware));
        assert!(seen.contains(&GenAction::HttpGrammarAware));
        assert_eq!(seen.len(), ACTIONS.len() + 2);
    }

    #[test]
    fn action_names_are_stable_and_distinct() {
        let names: std::collections::HashSet<&str> = [
            GenAction::BroadHavoc,
            GenAction::DictionaryBiased,
            GenAction::ExploitStacked,
            GenAction::GrammarAware,
        ]
        .iter()
        .map(|a| a.as_str())
        .collect();
        assert_eq!(names.len(), 4);
    }
}
