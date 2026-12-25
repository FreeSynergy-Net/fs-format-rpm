//! Pattern: none (test). The seeded mutation row: every byte of a small package flipped, every length cut, with lowered bounds. Never a
//! panic, never memory beyond the bound (a counting allocator watches the peak of this test binary; it holds this one test only).

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{FILE, Files, Tag, cpio, gzip, rpm, rpm_with, run, xz, zstd};
use fs_format_rpm::Limits;

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is passed to the system allocator unchanged; only counters are added.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = LIVE.fetch_add(layout.size(), Ordering::SeqCst) + layout.size();
        PEAK.fetch_max(now, Ordering::SeqCst);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::SeqCst);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Bounds low enough that holding more than they allow would show in the peak.
fn low() -> Limits {
    Limits {
        max_header_entries: 64,
        max_header_bytes: 64 * 1024,
        max_entries: 50,
        max_name_len: 256,
        max_unpacked: 64 * 1024,
        max_inflated: 256 * 1024,
        max_text: 4096,
        max_relations: 64,
        max_decoder_kib: 1024,
        ..Limits::default()
    }
}

/// The same bounds with room for the dictionary of the xz preset the fixtures use.
fn roomy() -> Limits {
    Limits {
        max_decoder_kib: 16 * 1024,
        ..low()
    }
}

/// A small package with a few tags, relations and entries.
fn small(pack: fn(&[u8]) -> Vec<u8>, word: &str) -> Vec<u8> {
    let items: [(&str, u32, &[u8]); 4] = [
        ("./usr/bin/x", FILE, b"abc"),
        ("./usr/share/y", FILE, &[9u8; 3000]),
        ("./usr/bin/l", 0o120_777, b"x"),
        ("./etc/z", FILE, b""),
    ];
    let payload = pack(&cpio(&items));
    let mut files = Files::of(&items);
    files.digests = ["aa", "bb", "", "cc"].map(String::from).to_vec();
    let mut tags = vec![
        Tag::Text(1000, "fs-thing"),
        Tag::Text(1001, "1.0"),
        Tag::Text(1002, "1"),
        Tag::Text(1022, "noarch"),
        Tag::Text(1004, "A thing"),
        Tag::Text(1125, word),
        Tag::Texts(1049, &["a", "b"]),
        Tag::Texts(1050, &["1", ""]),
        Tag::Numbers(1048, &[12, 0]),
    ];
    tags.extend(files.tags());
    rpm_with(
        &[Tag::Numbers(1000, &[1]), Tag::Text(273, "00ff")],
        &tags,
        &payload,
    )
}

#[test]
fn flipped_bytes_and_cut_lengths_never_panic_and_never_hold_more_than_the_bound() {
    let bytes = small(gzip, "gzip");
    let reading = run(&bytes, low()).unwrap();
    assert_eq!(reading.entries.len(), 4);
    assert_eq!(reading.entries[0].digest.as_deref(), Some("aa"));
    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut ok = 0;
    for at in 0..bytes.len() {
        // a seeded xorshift picks the mask, so the run is the same every time
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let mut flipped = bytes.clone();
        flipped[at] ^= u8::try_from(seed % 255).unwrap() + 1;
        ok += usize::from(run(&flipped, low()).is_ok());
        let _ = run(&bytes[..at], low());
    }
    let peak = PEAK.load(Ordering::SeqCst) - base;
    // the bounds hold 256 KiB of inflated bytes and 1 MiB of decoder window at most; the input itself is the clone
    assert!(peak < 8 * 1024 * 1024, "peak {peak}");
    assert!(ok < bytes.len());

    // the bomb: 16 MiB of zeros in one entry, bound 256 KiB: refused, and the peak stays far below the size of the bomb
    let content = vec![0u8; 16 << 20];
    let raw = cpio(&[("./z", FILE, &content)]);
    drop(content);
    let bombs: Vec<Vec<u8>> = [
        (gzip as fn(&[u8]) -> Vec<u8>, "gzip"),
        (xz, "xz"),
        (zstd, "zstd"),
    ]
    .into_iter()
    .map(|(pack, word)| rpm(word, &pack(&raw)))
    .collect();
    drop(raw);
    let limits = Limits {
        max_unpacked: 1 << 30,
        ..low()
    };
    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    for bytes in &bombs {
        assert!(run(bytes, limits).is_err());
    }
    let peak = PEAK.load(Ordering::SeqCst) - base;
    assert!(peak < 4 * 1024 * 1024, "the bomb was held: peak {peak}");
}

#[test]
fn the_other_compressions_survive_the_same_mutation() {
    for (pack, word) in [(xz as fn(&[u8]) -> Vec<u8>, "xz"), (zstd, "zstd")] {
        let bytes = small(pack, word);
        run(&bytes, roomy()).unwrap_or_else(|e| panic!("{word}: {e}"));
        for at in 0..bytes.len() {
            let mut flipped = bytes.clone();
            flipped[at] ^= 0x5a;
            let _ = run(&flipped, roomy());
            let _ = run(&bytes[..at], roomy());
        }
    }
}
