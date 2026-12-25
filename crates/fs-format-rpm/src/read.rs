//! Pattern: Adapter - the read of an `.rpm`: the lead and both headers first (sizes judged against the file and the bounds), then the
//! payload through the bounded decoder and the cpio walk. Contents are never kept.

use crate::container::split;
use crate::cpio::{Raw, walk};
use crate::decode::{Bounded, Compression};
use crate::facts::{package, signature};
use crate::file_join::Join;
use crate::files_list::FileList;
use crate::header::Header;
use crate::limits::Limits;
use crate::names;
use crate::reading::{Payload, Reading};
use crate::refusal::Refusal;
use crate::relations::collect;
use crate::scripts;
use crate::tags;

fn stopped(stop: &dyn Fn() -> bool) -> Result<(), Refusal> {
    if stop() {
        Err(Refusal::Cancelled)
    } else {
        Ok(())
    }
}

/// The word of a payload tag; `None` when the header has none.
fn word(header: &Header<'_>, tag: u32, limits: Limits) -> Result<Option<String>, Refusal> {
    header
        .string(tag, limits)?
        .map(|bytes| {
            std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| Refusal::Unsupported("a payload word that is not text".into()))
        })
        .transpose()
}

/// Reads the `.rpm` in `bytes`: the lead, the signature header as data, the header facts and the file list of the header joined to the
/// payload, without extracting anything. The first refused part ends the read with its [`Refusal`]. `stop` is asked between the steps and on every read of
/// the decoder. Nothing is verified: not a signature, not a digest.
///
/// # Errors
/// [`Refusal`] for anything outside the bounds or the format.
pub fn read(bytes: &[u8], limits: Limits, stop: &dyn Fn() -> bool) -> Result<Reading, Refusal> {
    let limits = limits.clamped();
    let parts = split(bytes, limits)?;
    stopped(stop)?;
    let header = &parts.header;
    let format = word(header, tags::PAYLOAD_FORMAT, limits)?.unwrap_or_else(|| "cpio".into());
    if format != "cpio" {
        return Err(Refusal::Unsupported(format.chars().take(16).collect()));
    }
    let compression = word(header, tags::PAYLOAD_COMPRESSOR, limits)?;
    let decoder = Compression::from_word(compression.as_deref())?;
    let files = FileList::from_header(header, limits)?;
    let algorithm = files.algorithm;
    let mut reading = Reading {
        source: parts.source,
        package: package(header, limits)?,
        requires: collect(header, tags::REQUIRES, limits)?,
        recommends: collect(header, tags::RECOMMENDS, limits)?,
        provides: collect(header, tags::PROVIDES, limits)?,
        obsoletes: collect(header, tags::OBSOLETES, limits)?,
        conflicts: collect(header, tags::CONFLICTS, limits)?,
        payload: Payload {
            format,
            compression: compression.unwrap_or_else(|| "gzip".into()),
        },
        signature: signature(&parts.signature)?,
        scripts: scripts::collect(header, limits)?,
        digest_algorithm: algorithm,
        entries: Vec::new(),
    };
    stopped(stop)?;
    let mut join = Join::new(files);
    if !parts.payload.is_empty() {
        let mut stream = Bounded::open(parts.payload, decoder, limits, limits.max_inflated, stop)?;
        walk(
            &mut stream,
            limits,
            &mut |raw: Raw| match names::clean(&raw.name)? {
                Some(name) => join.entry(&name, &raw),
                None => Ok(()),
            },
        )?;
        stream.finish()?;
    }
    reading.entries = join.finish()?;
    Ok(reading)
}
