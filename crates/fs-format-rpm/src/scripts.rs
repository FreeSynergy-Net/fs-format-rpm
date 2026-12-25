//! Pattern: Value Object - which scripts a package carries. They run as root at install time, so their PRESENCE is reported as data; the
//! text of a script is never read (only the index is asked whether the tag is there), kept or run. Judging scripts is out of scope here.

use crate::header::Header;
use crate::header_values::Cap;
use crate::limits::Limits;
use crate::names;
use crate::reading::{Script, ScriptKind};
use crate::refusal::{Bound, Refusal};
use crate::tags::SCRIPTS;

/// The kinds in the order of [`SCRIPTS`].
const KINDS: [ScriptKind; 10] = [
    ScriptKind::PreInstall,
    ScriptKind::PostInstall,
    ScriptKind::PreUninstall,
    ScriptKind::PostUninstall,
    ScriptKind::PreTransaction,
    ScriptKind::PostTransaction,
    ScriptKind::Verify,
    ScriptKind::Trigger,
    ScriptKind::FileTrigger,
    ScriptKind::TransactionFileTrigger,
];

/// The longest interpreter text, in bytes.
const INTERPRETER_LEN: usize = 256;

/// The scripts of `header`: a kind is present when its script tag or its interpreter tag is in the index (`%post -p /sbin/ldconfig` has
/// an interpreter and no script text).
pub(crate) fn collect(header: &Header<'_>, limits: Limits) -> Result<Vec<Script>, Refusal> {
    let cap = Cap {
        count: limits.max_relations,
        count_bound: Bound::Relations,
        len: INTERPRETER_LEN,
        len_bound: Bound::Text,
    };
    let mut out = Vec::new();
    for (kind, (script, interpreter)) in KINDS.into_iter().zip(SCRIPTS) {
        if !header.has(script) && !header.has(interpreter) {
            continue;
        }
        let interpreters = header
            .strings(interpreter, cap)?
            .unwrap_or_default()
            .into_iter()
            .map(|bytes| names::text(bytes, limits).map(str::to_owned))
            .collect::<Result<Vec<_>, _>>()?;
        out.push(Script { kind, interpreters });
    }
    Ok(out)
}
