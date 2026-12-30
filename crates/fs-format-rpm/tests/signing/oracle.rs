//! Pattern: Test support - the ORACLE of the signing rows: the `rpm` tool's own `rpmkeys` over a private root below the target folder of
//! cargo that trusts exactly the keys imported into it (the system's rpm database is never touched). A missing `rpmkeys` FAILS the row.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

/// Where the `rpm` tool is expected (Fedora).
const RPMKEYS: &str = "/usr/bin/rpmkeys";

/// A new folder under the target folder of cargo (never the system temp folder).
fn folder(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "sign-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The `rpm` tool over a private root that trusts exactly the keys imported into it.
pub struct Oracle {
    dir: PathBuf,
}

fn rpmkeys(root: &Path, arguments: &[&str]) -> (bool, String) {
    assert!(
        Path::new(RPMKEYS).is_file(),
        "the oracle {RPMKEYS} is missing: install the package `rpm` (the signing rows need the rpm tool itself; no silent skip)"
    );
    let output = Command::new(RPMKEYS)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .arg("--root")
        .arg(root)
        .args(arguments)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

impl Oracle {
    /// A private root that trusts the armored public keys `keys`.
    pub fn trusting(name: &str, keys: &[String]) -> Self {
        let dir = folder(name);
        std::fs::create_dir_all(dir.join("root")).unwrap();
        for (n, key) in keys.iter().enumerate() {
            let path = dir.join(format!("key-{n}.asc"));
            std::fs::write(&path, key).unwrap();
            let (ok, text) = rpmkeys(&dir.join("root"), &["--import", path.to_str().unwrap()]);
            assert!(ok, "rpmkeys --import: {text}");
        }
        Self { dir }
    }

    /// `rpmkeys --checksig` and `-Kv` over `bytes`: whether both said yes, and their words.
    pub fn check(&self, name: &str, bytes: &[u8]) -> (bool, String) {
        let path = self.dir.join(format!("{name}.rpm"));
        std::fs::write(&path, bytes).unwrap();
        let path = path.to_str().unwrap();
        let root = self.dir.join("root");
        let (short_ok, short) = rpmkeys(&root, &["--checksig", path]);
        let (long_ok, long) = rpmkeys(&root, &["-Kv", path]);
        (short_ok && long_ok, format!("{short}{long}"))
    }

    /// Asserts the oracle says the package is good: `digests signatures OK`, and the three lines of `-Kv`.
    pub fn accepts(&self, name: &str, bytes: &[u8]) {
        let (ok, text) = self.check(name, bytes);
        assert!(ok, "the oracle refused: {text}");
        for word in [
            "digests signatures OK",
            "Header SHA256 digest: OK",
            "Payload SHA256 digest: OK",
        ] {
            assert!(text.contains(word), "no `{word}` in: {text}");
        }
        // the wording of the signature line differs between rpm versions ("Header OpenPGP V4 EdDSA/SHA256 signature" or "Header V4 EdDSA/SHA256 Signature, key ID ...: OK"): judge the exit code above, the algorithm and the word signature, not one phrasing
        let lower = text.to_ascii_lowercase();
        assert!(
            lower.contains("v4 eddsa/sha256 signature"),
            "no EdDSA signature line in: {text}"
        );
        assert!(!text.contains("NOKEY") && !text.contains("BAD"), "{text}");
    }

    /// Asserts the oracle refuses the package.
    pub fn refuses(&self, name: &str, bytes: &[u8]) -> String {
        let (ok, text) = self.check(name, bytes);
        assert!(!ok, "the oracle accepted: {text}");
        text
    }
}
