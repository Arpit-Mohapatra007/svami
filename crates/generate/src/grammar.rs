//! Design note Section 6: grammar-aware structured generation, Gramatron
//! style -- a flat automaton over a wire format's TLV structure, not a
//! parse-tree-based tool (Superion-style AST mutation would need source-
//! level structure this pipeline never has). Scoped to exactly one real
//! protocol today: DHCP option TLVs (RFC 2132), the one candidate in this
//! image's set whose Stage 1 protocol keywords actually match a format the
//! design note names (SNMP/ASN.1-BER, DHCP/DHCPv6 TLV, HTTP management).
//!
//! An option is `tag (1 byte) | length (1 byte) | value (length bytes)`,
//! repeated, optionally ending in the tag-255 terminator. Mutation works at
//! whole-option granularity (duplicate/delete/replace/re-roll one option),
//! matching Gramatron's own "large-scale mutation instead of localized tree
//! edits" -- not a per-byte edit, which is what DictionaryBiased already
//! does and is why this exists as a separate strategy.

use libafl_bolts::rands::Rand;
use std::num::NonZeroUsize;

/// One real DHCP option tag and its value length. `None` means variable --
/// a short random length is picked when generating or re-rolling it.
struct OptionSpec {
    tag: u8,
    fixed_len: Option<usize>,
}

const OPTION_TABLE: &[OptionSpec] = &[
    OptionSpec {
        tag: 1,
        fixed_len: Some(4),
    }, // Subnet Mask
    OptionSpec {
        tag: 3,
        fixed_len: Some(4),
    }, // Router
    OptionSpec {
        tag: 6,
        fixed_len: Some(4),
    }, // Domain Name Server
    OptionSpec {
        tag: 12,
        fixed_len: None,
    }, // Host Name
    OptionSpec {
        tag: 15,
        fixed_len: None,
    }, // Domain Name
    OptionSpec {
        tag: 28,
        fixed_len: Some(4),
    }, // Broadcast Address
    OptionSpec {
        tag: 50,
        fixed_len: Some(4),
    }, // Requested IP Address
    OptionSpec {
        tag: 51,
        fixed_len: Some(4),
    }, // IP Address Lease Time
    OptionSpec {
        tag: 53,
        fixed_len: Some(1),
    }, // DHCP Message Type
    OptionSpec {
        tag: 54,
        fixed_len: Some(4),
    }, // Server Identifier
    OptionSpec {
        tag: 55,
        fixed_len: None,
    }, // Parameter Request List
    OptionSpec {
        tag: 58,
        fixed_len: Some(4),
    }, // Renewal Time Value
    OptionSpec {
        tag: 59,
        fixed_len: Some(4),
    }, // Rebinding Time Value
    OptionSpec {
        tag: 61,
        fixed_len: None,
    }, // Client Identifier
];

/// Tag that marks the end of the options list. No length or value follows it.
const END_OPTION: u8 = 0xFF;

fn bounded(rand: &mut impl Rand, upper_bound_excl: usize) -> usize {
    match NonZeroUsize::new(upper_bound_excl) {
        Some(n) => rand.below(n),
        None => 0,
    }
}

fn random_value_len(rand: &mut impl Rand, spec: &OptionSpec) -> usize {
    spec.fixed_len.unwrap_or_else(|| 1 + bounded(rand, 8))
}

fn random_value(rand: &mut impl Rand, len: usize) -> Vec<u8> {
    (0..len).map(|_| rand.next() as u8).collect()
}

/// One parsed `(tag, value)` option.
type Option_ = (u8, Vec<u8>);

/// Builds a fresh, well-formed TLV stream from scratch, within `max_len`.
pub fn generate(rand: &mut impl Rand, max_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_len);
    loop {
        let spec = &OPTION_TABLE[bounded(rand, OPTION_TABLE.len())];
        let value_len = random_value_len(rand, spec);
        let needed = 2 + value_len;
        if out.len() + needed > max_len {
            break;
        }
        out.push(spec.tag);
        out.push(value_len as u8);
        out.extend(random_value(rand, value_len));
    }
    if out.len() < max_len {
        out.push(END_OPTION);
    }
    out
}

/// Parses `bytes` as a TLV option stream, stopping at the first END_OPTION
/// tag or the first option whose declared length would run past the end of
/// the buffer. Never panics on malformed input -- just returns whatever
/// prefix parsed cleanly, which may be empty.
fn parse_options(bytes: &[u8]) -> Vec<Option_> {
    let mut options = Vec::new();
    let mut pos = 0;
    while pos + 2 <= bytes.len() {
        let tag = bytes[pos];
        if tag == END_OPTION {
            break;
        }
        let len = bytes[pos + 1] as usize;
        if pos + 2 + len > bytes.len() {
            break;
        }
        options.push((tag, bytes[pos + 2..pos + 2 + len].to_vec()));
        pos += 2 + len;
    }
    options
}

fn serialize(options: &[Option_], max_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(max_len);
    for (tag, value) in options {
        let needed = 2 + value.len();
        if out.len() + needed > max_len {
            break;
        }
        out.push(*tag);
        out.push(value.len() as u8);
        out.extend_from_slice(value);
    }
    if out.len() < max_len {
        out.push(END_OPTION);
    }
    out
}

/// One whole-option-granularity edit on an already-parsed option list.
fn mutate_options(rand: &mut impl Rand, options: &mut Vec<Option_>) {
    let i = bounded(rand, options.len());
    match bounded(rand, 4) {
        0 => {
            // Duplicate.
            let copy = options[i].clone();
            options.push(copy);
        }
        1 => {
            // Delete.
            options.remove(i);
        }
        2 => {
            // Replace this option's tag (and therefore its length) with a
            // different one from the table, fresh random value.
            let spec = &OPTION_TABLE[bounded(rand, OPTION_TABLE.len())];
            let value_len = random_value_len(rand, spec);
            options[i] = (spec.tag, random_value(rand, value_len));
        }
        _ => {
            // Re-roll this option's value, same tag and length.
            let len = options[i].1.len();
            options[i].1 = random_value(rand, len);
        }
    }
}

/// Best-effort re-parse of `current` as a TLV stream, applies one
/// whole-option edit, and re-serializes within `max_len`. Falls back to a
/// fresh `generate()` when `current` doesn't parse into any option at all
/// (empty input, or a base input some other strategy produced that isn't
/// TLV-shaped) -- there is nothing to edit at option granularity otherwise.
pub fn mutate(rand: &mut impl Rand, current: &[u8], max_len: usize) -> Vec<u8> {
    let mut options = parse_options(current);
    if options.is_empty() {
        return generate(rand, max_len);
    }
    mutate_options(rand, &mut options);
    serialize(&options, max_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use libafl_bolts::rands::StdRand;

    fn rand() -> StdRand {
        StdRand::with_seed(0xDEAD_BEEF)
    }

    #[test]
    fn generated_output_parses_back_as_well_formed_options_within_max_len() {
        let mut r = rand();
        for _ in 0..50 {
            let bytes = generate(&mut r, 60);
            assert!(bytes.len() <= 60, "{} > 60", bytes.len());
            let options = parse_options(&bytes);
            // Every byte of declared value length must actually be present
            // -- parse_options already enforces that; just confirm it found
            // at least one option on a real run (not always guaranteed if
            // max_len is tiny, but 60 bytes comfortably fits several).
            assert!(!options.is_empty());
        }
    }

    #[test]
    fn generate_respects_a_tiny_max_len_without_panicking() {
        let mut r = rand();
        for max_len in 0..6 {
            let bytes = generate(&mut r, max_len);
            assert!(bytes.len() <= max_len);
        }
    }

    #[test]
    fn mutate_on_malformed_input_falls_back_to_generate() {
        let mut r = rand();
        let bytes = mutate(&mut r, &[0xFF], 60);
        assert!(bytes.len() <= 60);
        let bytes = mutate(&mut r, &[], 60);
        assert!(bytes.len() <= 60);
    }

    #[test]
    fn mutate_preserves_well_formedness_and_max_len_across_many_rounds() {
        let mut r = rand();
        let mut bytes = generate(&mut r, 60);
        for _ in 0..200 {
            bytes = mutate(&mut r, &bytes, 60);
            assert!(bytes.len() <= 60, "{} > 60", bytes.len());
            // parse_options must not panic and must not read past the
            // buffer -- already guaranteed structurally, exercised here.
            let _ = parse_options(&bytes);
        }
    }

    #[test]
    fn duplicate_edit_grows_the_option_count_by_one() {
        let base = vec![1u8, 4, 1, 2, 3, 4, END_OPTION];
        let options = parse_options(&base);
        let before = options.len();
        // Force the "duplicate" branch by constructing a deterministic rand
        // sequence is overkill here -- instead just call the helper enough
        // times across seeds and check growth happened at least once.
        let mut grew = false;
        for seed in 0..40u64 {
            let mut rr = StdRand::with_seed(seed);
            let mut opts = options.clone();
            mutate_options(&mut rr, &mut opts);
            if opts.len() == before + 1 {
                grew = true;
                break;
            }
        }
        assert!(grew, "duplicate branch never observed across 40 seeds");
    }
}
