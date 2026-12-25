//! Pattern: Guard - the ONE place that opens a decoder. Every byte of the payload of an `.rpm` comes out of a [`Bounded`], which counts
//! the inflated bytes while they are read and refuses past the bound; no other file of this crate names a decoder (a test reads the
//! source files to prove it). The cpio walk takes only a `Bounded`, whose constructor is private here, so an unbounded read has no way in.

use std::cell::Cell;
use std::io::{self, BufRead, Read};
use std::rc::Rc;

use flate2::bufread::GzDecoder;

use crate::limits::Limits;
use crate::refusal::{Bound, Refusal};

/// The compression of the payload, by the word of the header tag `PAYLOADCOMPRESSOR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Compression {
    None,
    Gzip,
    Xz,
    Zstd,
}

impl Compression {
    /// `None` (no tag) is gzip, as the `rpm` tool reads it; `identity` is the plain payload.
    pub(crate) fn from_word(word: Option<&str>) -> Result<Self, Refusal> {
        match word {
            None | Some("gzip") => Ok(Self::Gzip),
            Some("identity") => Ok(Self::None),
            Some("xz") => Ok(Self::Xz),
            Some("zstd") => Ok(Self::Zstd),
            Some(other) => Err(Refusal::Unsupported(other.chars().take(16).collect())),
        }
    }
}

/// The error a [`Bounded`] ends with, carried inside an `io::Error`.
#[derive(Debug)]
enum Stopped {
    Bound(Bound),
    Cancelled,
}

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "stopped: {self:?}")
    }
}

impl std::error::Error for Stopped {}

/// The compressed bytes of the payload, handed to a decoder; it counts what is left, so that after the decoder has ended the caller can
/// see whether the decoder used the payload up. The count is only as exact as the decoder's reading: a decoder that read ahead past the
/// end of its first member, stream or frame would hide trailing bytes from it. None of the three does: gzip (`flate2` bufread) consumes
/// exactly what it used; xz (`lzma-rust2`) reads the header, block header, padding, check, index and footer by exact size and each LZMA2
/// chunk by `read_exact` of the compressed size the chunk header declares; zstd (`ruzstd`) reads every header, block and checksum by
/// `read_exact` of its declared size. Read in the sources of the versions pinned in `Cargo.lock`; the rows of `tests/trailing_large.rs`
/// prove it for a second member, stream or frame whose compressed size is over 64 KiB, but do not replace a re-check on a decoder update.
struct Tracked<'a> {
    bytes: &'a [u8],
    left: Rc<Cell<usize>>,
}

impl Read for Tracked<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.bytes.read(buf)?;
        self.left.set(self.bytes.len());
        Ok(n)
    }
}

impl BufRead for Tracked<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        Ok(self.bytes)
    }

    fn consume(&mut self, amount: usize) {
        self.bytes = &self.bytes[amount.min(self.bytes.len())..];
        self.left.set(self.bytes.len());
    }
}

/// A reader that counts what comes out of the decoder and stops with a refusal once more than the cap has come out, or the stop callback
/// says so. The cap is the lower of the inflate bound and the ratio bound.
pub(crate) struct Bounded<'a> {
    inner: Box<dyn Read + 'a>,
    produced: u64,
    cap: u64,
    cap_is: Bound,
    stop: &'a dyn Fn() -> bool,
    left: Rc<Cell<usize>>,
}

impl<'a> Bounded<'a> {
    /// Opens the decoder of `compression` over `bytes`; at most `max` bytes come out, and at most `ratio` times the length of `bytes`
    /// once `limits.ratio_from` bytes are passed.
    pub(crate) fn open(
        bytes: &'a [u8],
        compression: Compression,
        limits: Limits,
        max: u64,
        stop: &'a dyn Fn() -> bool,
    ) -> Result<Self, Refusal> {
        let left = Rc::new(Cell::new(bytes.len()));
        let source = Tracked {
            bytes,
            left: Rc::clone(&left),
        };
        let inner: Box<dyn Read + 'a> = match compression {
            Compression::None => Box::new(source),
            Compression::Gzip => Box::new(GzDecoder::new(source)),
            Compression::Xz => Box::new(lzma_rust2::XzReader::new_mem_limit(
                source,
                false,
                limits.max_decoder_kib,
            )),
            Compression::Zstd => Box::new(
                ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
                    source,
                    u64::from(limits.max_decoder_kib) * 1024,
                )
                .map_err(|e| Refusal::BadPayload(format!("zstd: {e}")))?,
            ),
        };
        let by_ratio = limits
            .max_ratio
            .saturating_mul(bytes.len() as u64)
            .max(limits.ratio_from);
        let (cap, cap_is) = if by_ratio < max {
            (by_ratio, Bound::Ratio)
        } else {
            (max, Bound::Inflated)
        };
        Ok(Self {
            inner,
            produced: 0,
            cap,
            cap_is,
            stop,
            left,
        })
    }

    /// Ends the stream after the cpio trailer: reads what is left of the decoder (still within the bounds), refuses any byte other than
    /// zero after the trailer (only the padding of the cpio may follow), and refuses any compressed byte of the payload that the decoder
    /// did not use (a second gzip member, xz stream or zstd frame, or plain garbage): the `rpm` tool reads those, so a reader that did
    /// not would show fewer entries than are installed.
    pub(crate) fn finish(&mut self) -> Result<(), Refusal> {
        let mut buf = [0u8; 4096];
        loop {
            match self.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if buf[..n].iter().any(|&b| b != 0) {
                        return Err(Refusal::BadPayload("data after the cpio trailer".into()));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Self::refusal(&e)),
            }
        }
        if self.left.get() == 0 {
            Ok(())
        } else {
            Err(Refusal::TrailingData)
        }
    }

    /// The refusal of an `io::Error` that came out of a read.
    pub(crate) fn refusal(error: &io::Error) -> Refusal {
        match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<Stopped>())
        {
            Some(Stopped::Bound(bound)) => Refusal::TooLarge(*bound),
            Some(Stopped::Cancelled) => Refusal::Cancelled,
            None => Refusal::BadPayload(error.to_string()),
        }
    }
}

impl Read for Bounded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if (self.stop)() {
            return Err(io::Error::other(Stopped::Cancelled));
        }
        // never ask the decoder for more than what is left of the cap, plus one byte to see that it would go past
        let room = self.cap.saturating_sub(self.produced);
        let ask = usize::try_from(room.saturating_add(1)).map_or(buf.len(), |r| r.min(buf.len()));
        let n = self.inner.read(&mut buf[..ask])?;
        self.produced += n as u64;
        if self.produced > self.cap {
            return Err(io::Error::other(Stopped::Bound(self.cap_is)));
        }
        Ok(n)
    }
}
