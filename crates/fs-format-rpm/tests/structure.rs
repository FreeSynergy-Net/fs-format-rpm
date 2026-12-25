//! Pattern: none (test). The structural reason that no read of a payload is unbounded: only `decode.rs` names a decoder, the cpio walk,
//! the one reader of payload bytes, takes a `Bounded` and nothing else, and the foreign `rpm` crate is named in the writer only.

use std::fs;

#[test]
fn only_the_bounded_reader_names_a_decoder_and_the_walk_takes_nothing_else() {
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let mut seen = 0;
    for item in fs::read_dir(src).unwrap() {
        let path = item.unwrap().path();
        let text = fs::read_to_string(&path).unwrap();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        for word in [
            "GzDecoder",
            "XzReader",
            "StreamingDecoder",
            "flate2::",
            "lzma_rust2::",
            "ruzstd::",
            "read_to_end",
        ] {
            if name != "decode.rs" {
                assert!(!text.contains(word), "{name} names {word}");
            }
        }
        if name != "build.rs" {
            assert!(!text.contains("rpm::"), "{name} names the foreign crate");
        }
        if name == "cpio.rs" {
            assert!(text.contains("stream: &mut Bounded<'_>"));
            assert!(
                !text.contains("&mut dyn Read"),
                "the walk must not take a plain reader"
            );
            seen += 1;
        }
    }
    assert_eq!(seen, 1);
}
