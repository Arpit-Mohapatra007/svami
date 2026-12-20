//! Builds a function model over the recovered boundaries: each function's
//! address range, the internal functions and library imports it calls, and
//! its role. An Input-Stream-Function (ISF) directly calls a networking
//! receive import; a Helper-Function (HPF) is a thin wrapper dominated by a
//! memory allocator import. The middle role (Process-Function) is assigned
//! later, during Call Chain Unit construction.

use std::collections::BTreeSet;

use crate::image::Image;
use crate::phase1::FunctionBoundaries;

/// Networking receive imports whose direct call marks a function as an ISF.
/// Bare `read` is deliberately excluded: the design's ISF read is "read on a
/// socket descriptor", which cannot be told from file I/O statically, so it
/// is left to the dynamic import-hook pass. recv/recvfrom/recvmsg are
/// unambiguous socket receives.
const RECEIVE_IMPORTS: [&str; 3] = ["recv", "recvfrom", "recvmsg"];

/// Allocator imports. A function dominated by these is a helper.
const ALLOCATOR_IMPORTS: [&str; 5] = ["malloc", "calloc", "realloc", "free", "memalign"];

/// Largest function body (bytes) still considered a thin allocator wrapper.
const HPF_MAX_BODY_BYTES: u64 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Isf,
    Prf,
    Hpf,
}

pub struct Function {
    pub entry: u64,
    pub end: u64,
    /// Entries of internal functions this one directly calls.
    pub internal_calls: Vec<u64>,
    /// Names of library imports this one directly calls.
    pub import_calls: Vec<String>,
    pub role: Option<Role>,
}

pub struct FunctionModel {
    pub functions: Vec<Function>,
    pub isf: Vec<u64>,
    pub hpf: Vec<u64>,
    /// Count of direct call sites that targeted a resolved import.
    pub import_call_sites: usize,
}

/// Assemble the function model from the image and Phase 1 boundaries.
pub fn build(image: &Image, boundaries: &FunctionBoundaries) -> FunctionModel {
    // Real functions are recovered entries that are not PLT import stubs.
    let real_entries: Vec<u64> = boundaries
        .entries
        .iter()
        .copied()
        .filter(|a| !image.imports.contains_key(a))
        .collect();
    let real_set: BTreeSet<u64> = real_entries.iter().copied().collect();

    let mut functions = Vec::with_capacity(real_entries.len());
    let mut isf = Vec::new();
    let mut hpf = Vec::new();
    let mut import_call_sites = 0usize;

    for (idx, &entry) in real_entries.iter().enumerate() {
        let end = function_end(image, &real_entries, idx, entry);

        let mut internal_calls = BTreeSet::new();
        let mut import_calls: Vec<String> = Vec::new();
        for (_, &target) in boundaries.call_sites.range(entry..end) {
            if let Some(name) = image.imports.get(&target) {
                import_calls.push(name.clone());
                import_call_sites += 1;
            } else if real_set.contains(&target) {
                internal_calls.insert(target);
            }
        }

        let role = classify(&import_calls, end - entry);
        match role {
            Some(Role::Isf) => isf.push(entry),
            Some(Role::Hpf) => hpf.push(entry),
            _ => {}
        }

        functions.push(Function {
            entry,
            end,
            internal_calls: internal_calls.into_iter().collect(),
            import_calls,
            role,
        });
    }

    FunctionModel {
        functions,
        isf,
        hpf,
        import_call_sites,
    }
}

/// Decide a function's role from the imports it calls and its body size. ISF
/// takes precedence: a function that receives network data is an input
/// function even if it also allocates.
fn classify(import_calls: &[String], body_bytes: u64) -> Option<Role> {
    if import_calls
        .iter()
        .any(|n| RECEIVE_IMPORTS.contains(&n.as_str()))
    {
        return Some(Role::Isf);
    }
    if import_calls.is_empty() {
        return None;
    }
    let allocator = import_calls
        .iter()
        .filter(|n| ALLOCATOR_IMPORTS.contains(&n.as_str()))
        .count();
    let dominated = allocator > 0 && allocator * 2 >= import_calls.len();
    if dominated && body_bytes <= HPF_MAX_BODY_BYTES {
        return Some(Role::Hpf);
    }
    None
}

/// End of the function at `real_entries[idx]`: the next real entry, capped at
/// the end of the executable region the entry sits in.
fn function_end(image: &Image, real_entries: &[u64], idx: usize, entry: u64) -> u64 {
    let region_end = image.region_of(entry).map(|r| r.end()).unwrap_or(entry);
    match real_entries.get(idx + 1) {
        Some(&next) if next > entry && next <= region_end => next,
        _ => region_end,
    }
}
