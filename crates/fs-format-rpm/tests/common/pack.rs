//! The payload compressions of the test packages.

use std::io::Write;

pub fn gzip(raw: &[u8]) -> Vec<u8> {
    let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    z.write_all(raw).unwrap();
    z.finish().unwrap()
}

pub fn xz(raw: &[u8]) -> Vec<u8> {
    let mut z =
        lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(1)).unwrap();
    z.write_all(raw).unwrap();
    z.finish().unwrap()
}

pub fn zstd(raw: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(raw, ruzstd::encoding::CompressionLevel::Fastest)
}

pub fn plain(raw: &[u8]) -> Vec<u8> {
    raw.to_vec()
}
