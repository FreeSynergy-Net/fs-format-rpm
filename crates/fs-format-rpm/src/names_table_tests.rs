//! Pattern: none (test). Runs every case of the golden table `tests/data/name-rules.toml` against the name rules. The same bytes of the
//! table are in `fs-format-deb` and `fs-format-targz`, which run them against their own copies of the rules: the three tables stay
//! byte-equal until the rules are shared.

use super::{clean, text};
use crate::limits::Limits;
use crate::refusal::{Bound, Refusal};

const TABLE: &str = include_str!("../tests/data/name-rules.toml");

/// One case of the table: `key = "value"` or `key = number` lines under each `[[case]]` header.
#[derive(Default)]
struct Case {
    note: String,
    hex: String,
    max: usize,
    expect: String,
    clean: String,
    kind: String,
}

fn cases() -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    for line in TABLE
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if line == "[[case]]" {
            out.push(Case::default());
            continue;
        }
        let (key, value) = line.split_once(" = ").expect("a key = value line");
        let value = value.trim_matches('"');
        let case = out.last_mut().expect("a case header first");
        match key {
            "note" => case.note = value.to_string(),
            "hex" => case.hex = value.to_string(),
            "max" => case.max = value.parse().expect("a number"),
            "expect" => case.expect = value.to_string(),
            "clean" => case.clean = value.to_string(),
            "kind" => case.kind = value.to_string(),
            other => panic!("unknown key {other}"),
        }
    }
    out
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The pipeline of this crate for one name: the text rule, then the path cleaning.
fn run(bytes: &[u8], limits: Limits) -> Result<Option<String>, Refusal> {
    clean(text(bytes, limits)?)
}

#[test]
fn every_case_of_the_golden_table_holds() {
    let all = cases();
    assert!(
        all.len() >= 30,
        "the table is read whole: {} cases",
        all.len()
    );
    for case in all {
        let limits = Limits {
            max_name_len: case.max,
            ..Limits::default()
        };
        let got = run(&unhex(&case.hex), limits);
        let note = &case.note;
        if case.expect == "accepted" {
            let want = (case.clean != "none").then_some(case.clean.clone());
            assert_eq!(got, Ok(want), "{note}");
        } else {
            let want = match case.kind.as_str() {
                "bad-text" => Refusal::BadName,
                "leaves-directory" => Refusal::LeavesDirectory,
                "too-long" => Refusal::TooLarge(Bound::NameLen),
                other => panic!("unknown kind {other}"),
            };
            assert_eq!(got, Err(want), "{note}");
        }
    }
}

/// Pins today's behaviour: a NUL at the END of a name is refused as bad text. For cpio the name field's own NUL terminator is removed
/// first (the format's terminator); a second NUL before it is part of the name and is refused. The tar.gz reader drops a trailing NUL
/// and accepts the name; that difference is a known finding in the CHECKLIST, to be removed together with the shared name rules.
#[test]
fn a_nul_at_the_end_of_a_name_is_refused() {
    assert_eq!(
        run(b"a/b\0", Limits::default()),
        Err(Refusal::BadName),
        "a trailing NUL is refused"
    );
}
