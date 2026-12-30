//! Pattern: Test support - the helpers of the signing rows: a small package made by this crate's own writer, a test signer (rPGP, a
//! throwaway Ed25519 legacy v4 key made in the test, a detached binary signature packet over the region; it counts its calls and keeps
//! the region it was given), and the ORACLE: the `rpm` tool's own `rpmkeys` over a private root below the target folder of cargo (the
//! system's rpm database is never touched). A missing `rpmkeys` FAILS the row (never a silent skip).
#![allow(dead_code)] // each test file uses only a part of the shared helpers

mod oracle;

use std::cell::{Cell, RefCell};

use fs_format_rpm::{HeaderSigner, SignAsk, write};
use fs_lib_package_spec::{PackageKind, PackageSpec, SpecFile};
use pgp::composed::{
    ArmorOptions, DetachedSignature, KeyType, SecretKeyParamsBuilder, SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::ser::Serialize;
use pgp::types::{KeyVersion, Password};

#[allow(unused_imports)] // only the oracle rows use it
pub use oracle::Oracle;

/// The `name-version-release-arch` of the small package.
pub const EXPECT: &str = "fs-sign-probe-1.0.0-1-noarch";
/// The summary of the small package (a header text the tamper rows change).
pub const SUMMARY: &str = "a small test package";
/// The ask of most rows.
pub const ASK: SignAsk<'static> = SignAsk {
    expect: EXPECT,
    resign: false,
};

/// The small unsigned noarch package, made by this crate's writer.
pub fn unsigned() -> Vec<u8> {
    let spec = PackageSpec {
        name: "fs-sign-probe".into(),
        arch: "noarch".into(),
        version: "1.0.0".into(),
        release: "1".into(),
        license: "MIT".into(),
        summary: SUMMARY.into(),
        description: "The package the signing rows sign.".into(),
        url: None,
        files: vec![
            SpecFile::file(
                "/usr/share/freesynergy/programs/sign-probe/hello.txt",
                b"hello from the signing rows\n".to_vec(),
                0o644,
                false,
            )
            .unwrap(),
        ],
        links: Vec::new(),
        requires: Vec::new(),
        provides: Vec::new(),
        obsoletes: Vec::new(),
        conflicts: Vec::new(),
        source_date: 1_767_000_000,
        kind: PackageKind::Program,
        capability_prefixes: Vec::new(),
        extra_binaries: Vec::new(),
    };
    let mut bytes = Vec::new();
    write(&spec.checked().unwrap(), &mut bytes).unwrap();
    bytes
}

/// A signer over a throwaway key; it counts its calls and keeps the last region.
pub struct TestSigner {
    key: SignedSecretKey,
    pub calls: Cell<usize>,
    pub region: RefCell<Vec<u8>>,
    /// When set, the signer says no with this text.
    pub refuse: Option<&'static str>,
    /// When set, the answer is these bytes instead of a signature.
    pub answer: Option<Vec<u8>>,
}

impl TestSigner {
    /// A new key for `user_id`.
    pub fn new(user_id: &str) -> Self {
        let key = SecretKeyParamsBuilder::default()
            .version(KeyVersion::V4)
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id(user_id.to_owned())
            .build()
            .unwrap()
            .generate(rand::thread_rng())
            .unwrap();
        Self {
            key,
            calls: Cell::new(0),
            region: RefCell::new(Vec::new()),
            refuse: None,
            answer: None,
        }
    }

    /// The armored public key.
    pub fn public(&self) -> String {
        self.key
            .to_public_key()
            .to_armored_string(ArmorOptions::default())
            .unwrap()
    }
}

impl HeaderSigner for TestSigner {
    type Failure = String;

    fn sign(&self, region: &[u8]) -> Result<Vec<u8>, String> {
        self.calls.set(self.calls.get() + 1);
        *self.region.borrow_mut() = region.to_vec();
        if let Some(why) = self.refuse {
            return Err(why.to_owned());
        }
        if let Some(answer) = &self.answer {
            return Ok(answer.clone());
        }
        let signature = DetachedSignature::sign_binary_data(
            rand::thread_rng(),
            &*self.key,
            &Password::empty(),
            HashAlgorithm::Sha256,
            region,
        )
        .map_err(|e| e.to_string())?;
        signature.to_bytes().map_err(|e| e.to_string())
    }
}

/// The bytes with the first `from` replaced by `to` (same length).
pub fn replaced(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    let at = bytes
        .windows(from.len())
        .position(|w| w == from)
        .expect("the text is in the package");
    bytes[at..at + to.len()].copy_from_slice(to);
    bytes
}
