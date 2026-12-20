//! Phase 2 — Call Chain Unit (CCU) construction.
//!
//! Starting from an Input-Stream-Function, the call graph is followed outward
//! to the set of functions the input buffer can reach, bounded by a fixed
//! depth (call hops) and a fixed breadth (fan-out per function). The ISF is
//! the root; allocator helpers keep their HPF role; every other reached
//! function is a Process-Function. Only direct calls appear here; calls made
//! through a register or jump table are recovered later by dynamic hooking.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, VecDeque};

use crate::roles::{Function, FunctionModel, Role};

/// Call hops followed from the ISF. Fixed for every candidate and image.
pub const LOCKED_DEPTH: u32 = 7;
/// Maximum callees expanded from any one function.
pub const BREADTH_CAP: usize = 8;

pub struct CcuFunction {
    pub address: u64,
    pub role: Role,
    /// Hops from the ISF root (the ISF itself is 0).
    pub depth: u32,
}

pub struct CallChainUnit {
    pub isf: u64,
    pub depth: u32,
    pub breadth_cap: usize,
    /// Functions in the unit, sorted by address.
    pub functions: Vec<CcuFunction>,
    /// Times a function's callees were truncated by the breadth cap.
    pub breadth_truncations: usize,
}

impl CallChainUnit {
    pub fn role_counts(&self) -> (usize, usize, usize) {
        let mut isf = 0;
        let mut prf = 0;
        let mut hpf = 0;
        for f in &self.functions {
            match f.role {
                Role::Isf => isf += 1,
                Role::Prf => prf += 1,
                Role::Hpf => hpf += 1,
            }
        }
        (isf, prf, hpf)
    }
}

/// Build one Call Chain Unit rooted at `isf`.
pub fn build_ccu(model: &FunctionModel, isf: u64, depth: u32, breadth_cap: usize) -> CallChainUnit {
    let by_entry: BTreeMap<u64, &Function> = model.functions.iter().map(|f| (f.entry, f)).collect();
    let hpf: BTreeMap<u64, ()> = model.hpf.iter().map(|&a| (a, ())).collect();

    // Breadth-first outward from the ISF, recording the hop count at which
    // each function was first reached.
    let mut reached: BTreeMap<u64, u32> = BTreeMap::new();
    reached.insert(isf, 0);
    let mut queue: VecDeque<(u64, u32)> = VecDeque::from([(isf, 0u32)]);
    let mut breadth_truncations = 0usize;

    while let Some((addr, d)) = queue.pop_front() {
        if d >= depth {
            continue;
        }
        let Some(func) = by_entry.get(&addr) else {
            continue;
        };
        if func.internal_calls.len() > breadth_cap {
            breadth_truncations += 1;
        }
        for &callee in func.internal_calls.iter().take(breadth_cap) {
            if let Entry::Vacant(slot) = reached.entry(callee) {
                slot.insert(d + 1);
                queue.push_back((callee, d + 1));
            }
        }
    }

    let functions = reached
        .into_iter()
        .map(|(address, depth)| CcuFunction {
            address,
            role: if address == isf {
                Role::Isf
            } else if hpf.contains_key(&address) {
                Role::Hpf
            } else {
                Role::Prf
            },
            depth,
        })
        .collect();

    CallChainUnit {
        isf,
        depth,
        breadth_cap,
        functions,
        breadth_truncations,
    }
}
