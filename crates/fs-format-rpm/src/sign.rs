//! Pattern: Facade - [`sign_package`]: the header signature of an `.rpm` inserted by the FORMAT package. The signer (on the caller's side,
//! the vault word `sign`) only signs bounded bytes, the header region; this crate judges the package, asks the signer once and writes
//! the new signature header. No file, no network, no clock, no key.
//!
//! # Guarantees
//! 1. Order: the ceiling, the lead and both headers (the crate's own bounded reader), the expected name, version, release and arch (field by field), an earlier
//!    signature and the form of the signature header are judged BEFORE the signer is asked; a refusal there never reaches the signer.
//! 2. The region handed to the signer is the header exactly as stored in the input (what the `rpm` tool hashes and verifies); the
//!    answer's `signed_sha256` and the `SHA256` tag are the digest of that same slice.
//! 3. No time is offered to the signer: the time inside the signature is the signer's own.
//! 4. A signer failure passes through unchanged as [`SignPackageError::Signer`]; an answer that is not one signature packet is
//!    [`SignPackageError::SignatureUnusable`]; either way no bytes come back.
//! 5. With `resign` an earlier signature is dropped with every digest and size of the earlier header; without it a signed input is
//!    refused. The lead, the header and the payload are copied unchanged.

use crate::container::{LEAD, split};
use crate::facts::package;
use crate::limits::Limits;
use crate::refusal::Refusal;
use crate::sign_refusal::SignPackageError;
use crate::signature_form::{Form, judge};
use crate::signature_header::{NewSignature, build, sha256_hex};
use crate::signature_packet::SignaturePacket;

/// The largest input [`sign_package`] takes, in bytes: `RPMSIGTAG_SIZE` (the size of the header and the payload) is a 32-bit number,
/// and the package is held in memory once as input and once as output.
pub const SIGN_CEILING: u64 = 0xffff_ffff;

/// Pattern: Strategy - the one that signs the header region: on the caller's side the vault word `sign`, never a key in this crate.
pub trait HeaderSigner {
    /// Why the signer said no (passed through unchanged).
    type Failure;

    /// The caller signs with the vault purpose `package` and answers a BINARY signature (signature type binary document, never a text
    /// signature): the `rpm` tool verifies the header bytes, not a canonical text.
    ///
    /// Signs `region` and answers ONE binary `OpenPGP` detached signature packet over it (signature type binary document).
    ///
    /// # Errors
    /// The signer's own failure.
    fn sign(&self, region: &[u8]) -> Result<Vec<u8>, Self::Failure>;
}

/// What is asked of [`sign_package`] besides the bytes and the signer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignAsk<'a> {
    /// The four fields of the package the build names; the header must say exactly these, FIELD BY FIELD (never one joined string: a
    /// `-` inside a field could make two splits of one text equal), checked before the signer is asked.
    pub name: &'a str,
    /// The version the build names.
    pub version: &'a str,
    /// The release the build names.
    pub release: &'a str,
    /// The architecture the build names.
    pub arch: &'a str,
    /// Re-sign: an input that carries a signature loses it and every earlier digest first (without it such an input is refused).
    pub resign: bool,
}

/// The answer of [`sign_package`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPackage {
    /// The signed package.
    pub bytes: Vec<u8>,
    /// The SHA-256 (lower-case hex) of the exact region handed to the signer.
    pub signed_sha256: String,
}

fn refused<E>(refusal: &Refusal) -> SignPackageError<E> {
    match refusal {
        Refusal::TooLarge(_) => SignPackageError::TooLarge,
        _ => SignPackageError::Unreadable,
    }
}

/// Signs the package `input` through `signer` as `ask` says.
///
/// # Errors
/// [`SignPackageError`]: `too-large`, `unreadable`, `package-unexpected`, `already-signed`, `form-unsupported` (all before the signer
/// is asked); `signer`; `signature-unusable`.
pub fn sign_package<S: HeaderSigner>(
    input: &[u8],
    signer: &S,
    ask: &SignAsk<'_>,
) -> Result<SignedPackage, SignPackageError<S::Failure>> {
    if u64::try_from(input.len()).map_or(true, |length| length > SIGN_CEILING) {
        return Err(SignPackageError::TooLarge);
    }
    let limits = Limits::default();
    let parts = split(input, limits).map_err(|refusal| refused(&refusal))?;
    let facts = package(&parts.header, limits).map_err(|refusal| refused(&refusal))?;
    if (
        &facts.name[..],
        &facts.version[..],
        &facts.release[..],
        &facts.arch[..],
    ) != (ask.name, ask.version, ask.release, ask.arch)
    {
        return Err(SignPackageError::PackageUnexpected);
    }
    let Form::Known { signed, kept } =
        judge(&parts.signature).map_err(|refusal| refused(&refusal))?
    else {
        return Err(SignPackageError::FormUnsupported);
    };
    if signed && !ask.resign {
        return Err(SignPackageError::AlreadySigned);
    }
    let region = parts.header_bytes;
    let content_size = u32::try_from(region.len() + parts.payload.len())
        .map_err(|_| SignPackageError::TooLarge)?;
    let answer = signer.sign(region).map_err(SignPackageError::Signer)?;
    let packet = SignaturePacket::judge(&answer).ok_or(SignPackageError::SignatureUnusable)?;
    let signed_sha256 = sha256_hex(region);
    let header = build(NewSignature {
        region,
        region_sha256: &signed_sha256,
        content_size,
        packet,
        kept,
    })
    .ok_or(SignPackageError::TooLarge)?;
    let mut bytes = Vec::with_capacity(LEAD + header.len() + region.len() + parts.payload.len());
    bytes.extend_from_slice(&input[..LEAD]);
    bytes.extend(header);
    bytes.extend_from_slice(region);
    bytes.extend_from_slice(parts.payload);
    Ok(SignedPackage {
        bytes,
        signed_sha256,
    })
}
