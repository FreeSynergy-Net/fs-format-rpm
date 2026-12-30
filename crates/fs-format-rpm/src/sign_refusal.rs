//! Pattern: Value Object - why a package was not signed ([`SignPackageError`]): a closed set of stable code words.
//!
//! # Guarantees
//! 1. No variant carries key material or package bytes; the only payload is the caller's own signer failure, passed through unchanged.
//! 2. The code words are stable: a changed word is a minor release.

use std::fmt;

/// Why [`crate::sign_package`] gave no signed package. `E` is the failure of the caller's [`crate::HeaderSigner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignPackageError<E> {
    /// The input is not an `.rpm` this crate's bounded reader takes (lead, signature header, header), or a tag of the signature header
    /// has a value outside its type.
    Unreadable,
    /// The input is larger than [`crate::SIGN_CEILING`], or a header passes a bound of the reader's default limits.
    TooLarge,
    /// The package is not the expected name, version, release and arch the build names (field by field).
    PackageUnexpected,
    /// The signature header carries a header signature (`RSA`, `DSA`, `OPENPGP`) or a header-and-payload one (`PGP`, `GPG`), and
    /// re-signing was not asked.
    AlreadySigned,
    /// The signature header holds a tag this crate does not rewrite (the rpm v6 form, file or verity signatures, an unknown tag): it is
    /// neither dropped nor carried over silently.
    FormUnsupported,
    /// The signer said no; its failure as it gave it.
    Signer(E),
    /// The signer's answer is not exactly one binary `OpenPGP` signature packet of version 4 or 6 over binary data, within
    /// [`crate::MAX_SIGNATURE_PACKET`].
    SignatureUnusable,
}

impl<E> SignPackageError<E> {
    /// The stable word of the refusal (a signer failure is `signer`; its own word is the caller's).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::TooLarge => "too-large",
            Self::PackageUnexpected => "package-unexpected",
            Self::AlreadySigned => "already-signed",
            Self::FormUnsupported => "form-unsupported",
            Self::Signer(_) => "signer",
            Self::SignatureUnusable => "signature-unusable",
        }
    }
}

impl<E> fmt::Display for SignPackageError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl<E: fmt::Debug> std::error::Error for SignPackageError<E> {}
