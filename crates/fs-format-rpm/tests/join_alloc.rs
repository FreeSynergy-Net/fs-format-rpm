//! Pattern: none (test). A hostile header that lists 65 535 files with a tiny payload: refused, and the memory the join takes stays inside
//! the bound (a counting allocator watches the peak; this binary holds this one test only).

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{FILE, Files, refused, rpm_listed};
use fs_format_rpm::{Bound, Limits, Refusal};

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

/// The peak of the memory held while `read` refuses `bytes`, above what was held before.
fn peak_of(bytes: &[u8], limits: Limits) -> (Refusal, usize) {
    let base = LIVE.load(Ordering::SeqCst);
    PEAK.store(base, Ordering::SeqCst);
    let refusal = refused(bytes, limits);
    (refusal, PEAK.load(Ordering::SeqCst) - base)
}

#[test]
fn a_header_of_65535_files_and_a_tiny_payload_stays_inside_the_bound() {
    let names: Vec<String> = (0..65_535).map(|n| format!("./d/f{n}")).collect();
    let items: Vec<_> = names.iter().map(|n| (n.as_str(), FILE, &b""[..])).collect();
    let files = Files::of(&items);
    let bytes = rpm_listed("identity", &files, b"");
    drop(items);
    // inside the bound of the default: the files are all listed and none is in the payload; the join holds the list, nothing more
    let (refusal, peak) = peak_of(&bytes, Limits::default());
    assert!(matches!(refusal, Refusal::Mismatch(_)), "{refusal:?}");
    assert!(peak < 64 * 1024 * 1024, "the list took {peak} bytes");
    // over the bound: refused before any entry is made
    let low = Limits {
        max_file_list: 1000,
        max_entries: 1000,
        ..Limits::default()
    };
    let (refusal, peak) = peak_of(&bytes, low);
    assert_eq!(refusal, Refusal::TooLarge(Bound::FileList));
    assert!(peak < 2 * 1024 * 1024, "the refused list took {peak} bytes");
}
