//! Pattern: Guard - the outer shape of an `.rpm`: the lead (96 bytes), the signature header with its padding to 8 bytes, the header, and
//! the payload that is the rest. Every size is judged against the length of the file before it is used.

use crate::header::Header;
use crate::limits::Limits;
use crate::refusal::Refusal;

/// The bytes of the lead.
pub(crate) const LEAD: usize = 96;
/// The magic of the lead.
const MAGIC: [u8; 4] = [0xed, 0xab, 0xee, 0xdb];
/// The kind of signature the lead announces: a signature in header form.
const HEADER_SIGNATURE: u16 = 5;

/// The parts of an `.rpm`, borrowed from its bytes.
pub(crate) struct Parts<'a> {
    /// The lead says the package is a source package.
    pub(crate) source: bool,
    pub(crate) signature: Header<'a>,
    pub(crate) header: Header<'a>,
    /// The header exactly as stored (the region a header signature covers; the feature `sign` hands it to the signer).
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    pub(crate) header_bytes: &'a [u8],
    /// The compressed payload: everything after the header.
    pub(crate) payload: &'a [u8],
}

/// Splits `bytes` into its parts. The lead is judged first, then the signature header, then the header; the payload is not looked at.
pub(crate) fn split(bytes: &[u8], limits: Limits) -> Result<Parts<'_>, Refusal> {
    if bytes.len() < LEAD {
        return Err(Refusal::BadLead("the lead is cut off"));
    }
    if bytes[..4] != MAGIC {
        return Err(Refusal::BadLead("the magic is not that of an rpm"));
    }
    if !matches!(bytes[4], 3 | 4) {
        return Err(Refusal::BadLead("the lead has an unknown major version"));
    }
    let kind = u16::from_be_bytes([bytes[6], bytes[7]]);
    if kind > 1 {
        return Err(Refusal::BadLead("the lead has an unknown package type"));
    }
    if u16::from_be_bytes([bytes[78], bytes[79]]) != HEADER_SIGNATURE {
        return Err(Refusal::BadLead(
            "the lead does not announce a signature header",
        ));
    }
    let (signature, used) = Header::parse(&bytes[LEAD..], limits)?;
    // the signature header is padded so that the header starts on a multiple of 8 bytes of the file
    let header_at = LEAD + used.next_multiple_of(8);
    if header_at > bytes.len() {
        return Err(Refusal::BadHeader(
            "the padding of the signature header is cut off",
        ));
    }
    let (header, used) = Header::parse(&bytes[header_at..], limits)?;
    Ok(Parts {
        source: kind == 1,
        signature,
        header,
        header_bytes: &bytes[header_at..header_at + used],
        payload: &bytes[header_at + used..],
    })
}
