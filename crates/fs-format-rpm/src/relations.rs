//! Pattern: Value Object - the relations of a package (requires, recommends, provides, obsoletes, conflicts) as the header lists them:
//! the three parallel arrays of names, versions and flags are joined here, and the flags are kept as the header says them.

use crate::facts::{identity, text_of};
use crate::header::Header;
use crate::header_values::Cap;
use crate::limits::Limits;
use crate::refusal::{Bound, Refusal};
use crate::tags::Triple;

/// The comparison of a relation, from the flags of the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Comparison {
    /// No version is compared.
    Any,
    /// Below the version.
    Less,
    /// At most the version.
    LessOrEqual,
    /// Exactly the version.
    Equal,
    /// At least the version.
    GreaterOrEqual,
    /// Above the version.
    Greater,
    /// A combination of the three comparison bits that has no meaning.
    Unknown,
}

/// One relation: a name, a comparison and a version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relation {
    /// The name (a package, a capability, a file path or a `rpmlib(...)` feature).
    pub name: String,
    /// How the version is compared.
    pub comparison: Comparison,
    /// The version compared with; `None` when the header holds an empty text.
    pub version: Option<String>,
    /// The flags exactly as the header says them (pre-install and script bits, the `rpmlib` bit, ...).
    pub flags: u32,
}

const LESS: u32 = 1 << 1;
const GREATER: u32 = 1 << 2;
const EQUAL: u32 = 1 << 3;
const LESS_OR_EQUAL: u32 = LESS | EQUAL;
const GREATER_OR_EQUAL: u32 = GREATER | EQUAL;

fn comparison(flags: u32) -> Comparison {
    match flags & (LESS | GREATER | EQUAL) {
        0 => Comparison::Any,
        LESS => Comparison::Less,
        LESS_OR_EQUAL => Comparison::LessOrEqual,
        EQUAL => Comparison::Equal,
        GREATER_OR_EQUAL => Comparison::GreaterOrEqual,
        GREATER => Comparison::Greater,
        _ => Comparison::Unknown,
    }
}

/// The relation list of one triple of tags; empty when the package has none.
pub(crate) fn collect(
    header: &Header<'_>,
    triple: Triple,
    limits: Limits,
) -> Result<Vec<Relation>, Refusal> {
    let cap = |len| Cap {
        count: limits.max_relations,
        count_bound: Bound::Relations,
        len,
        len_bound: Bound::Text,
    };
    let Some(names) = header.strings(triple.name, cap(limits.max_name_len))? else {
        return Ok(Vec::new());
    };
    let versions = header
        .strings(triple.version, cap(limits.max_text))?
        .unwrap_or_default();
    let flags = header
        .numbers(triple.flags, limits.max_relations)?
        .unwrap_or_default();
    if versions.len() != names.len() || flags.len() != names.len() {
        return Err(Refusal::BadHeader(
            "the arrays of a relation differ in length",
        ));
    }
    names
        .iter()
        .zip(&versions)
        .zip(&flags)
        .map(|((name, version), flags)| {
            Ok(Relation {
                name: identity(name, limits)?,
                comparison: comparison(*flags),
                version: Some(text_of(version)).filter(|text| !text.is_empty()),
                flags: *flags,
            })
        })
        .collect()
}
