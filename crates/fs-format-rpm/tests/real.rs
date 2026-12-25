//! Pattern: none (test). Real packages, only when `FS_RPM_REAL_DIR` names a folder of `.rpm` files (ignored by default; the other tests
//! never depend on them): every one must read with the default limits, and a summary line of each is printed.

use fs_format_rpm::{Limits, read};

#[test]
#[ignore = "needs FS_RPM_REAL_DIR"]
fn real_packages_read_with_the_default_limits() {
    let Ok(dir) = std::env::var("FS_RPM_REAL_DIR") else {
        return;
    };
    let mut failed = Vec::new();
    let mut count = 0;
    let mut folders = vec![std::path::PathBuf::from(dir)];
    while let Some(folder) = folders.pop() {
        for item in std::fs::read_dir(&folder)
            .expect("the folder is readable")
            .flatten()
        {
            let path = item.path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|e| e == "rpm") {
                let bytes = std::fs::read(&path).expect("the file is readable");
                match read(&bytes, Limits::default(), &|| false) {
                    Ok(r) => println!(
                        "{} {} {}-{} {} entries={} digests={} requires={} compression={}",
                        path.display(),
                        r.package.name,
                        r.package.version,
                        r.package.release,
                        r.package.arch,
                        r.entries.len(),
                        r.entries.iter().filter(|e| e.digest.is_some()).count(),
                        r.requires.len(),
                        r.payload.compression
                    ),
                    Err(e) => failed.push(format!("{}: {e}", path.display())),
                }
                count += 1;
            }
        }
    }
    assert!(failed.is_empty(), "refused: {failed:#?}");
    assert!(count > 0, "no .rpm found");
}
