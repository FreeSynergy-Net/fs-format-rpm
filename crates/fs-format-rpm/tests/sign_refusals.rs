//! Pattern: Arrange-Act-Assert - every refusal of `sign_package`, and that the refusals before the signer never reach it (the test
//! signer counts its calls): another package, a signed input without re-signing, an unknown signature-header tag, a cut or hostile
//! input, an input over the ceiling and a header over the reader's bound; a signer failure passes through; an answer that is not one
//! signature packet is unusable. No refusal hands out bytes.
//!
//! Mutants these rows kill:
//! 1. the expect check moved after the signer call (or dropped): the call count is one, or the package is signed;
//! 2. the already-signed check dropped, or reading only the `OPENPGP` tag: a signed input is signed again without `resign`;
//! 3. an unknown tag of the signature header silently dropped or carried over: `form-unsupported` is not given;
//! 4. a signer failure mapped to another code, or bytes returned after it: `Signer(..)` is not what comes back;
//! 5. the packet check dropped (any answer inserted): garbage, two packets or a trailing byte are not `signature-unusable`;
//! 6. a bound read without the ceiling or a panic on a cut input: the cut rows panic or call the signer.

mod signing;

use fs_format_rpm::{HeaderSigner, SIGN_CEILING, SignAsk, SignPackageError, sign_package};
use signing::{ASK, TestSigner, unsigned};

type Refused = SignPackageError<String>;

fn signer() -> TestSigner {
    TestSigner::new("Refusal Row <refusal@example.invalid>")
}

#[test]
fn another_package_is_refused_before_the_signer_is_asked() {
    let signer = signer();
    // one field wrong at a time, the old joined form of the name as the name, and a `-` moved between two fields
    for ask in [
        SignAsk {
            version: "1.0.1",
            ..ASK
        },
        SignAsk {
            arch: "x86_64",
            ..ASK
        },
        SignAsk {
            release: "2",
            ..ASK
        },
        SignAsk {
            name: "fs-sign-probe-1.0.0",
            release: "",
            ..ASK
        },
        SignAsk {
            name: "fs-sign-probe-1.0.0-1",
            version: "",
            release: "",
            ..ASK
        },
        SignAsk {
            name: "fs-sign",
            version: "probe-1.0.0",
            ..ASK
        },
        SignAsk {
            name: "",
            version: "",
            release: "",
            arch: "",
            ..ASK
        },
    ] {
        assert_eq!(
            sign_package(&unsigned(), &signer, &ask),
            Err(Refused::PackageUnexpected)
        );
    }
    assert_eq!(signer.calls.get(), 0);
    assert!(sign_package(&unsigned(), &signer, &ASK).is_ok());
    assert_eq!(signer.calls.get(), 1);
}

#[test]
fn a_signed_input_is_refused_unless_re_signing_is_asked() {
    let first = signer();
    let once = sign_package(&unsigned(), &first, &ASK).unwrap();
    let second = signer();
    let refused = sign_package(&once.bytes, &second, &ASK);
    assert_eq!(refused, Err(Refused::AlreadySigned));
    assert_eq!(refused.unwrap_err().code(), "already-signed");
    assert_eq!(second.calls.get(), 0);
    let again = SignAsk {
        resign: true,
        ..ASK
    };
    assert!(sign_package(&once.bytes, &second, &again).is_ok());
    assert_eq!(second.calls.get(), 1);
}

/// `bytes` with the tag `from` of the signature header index renamed to `to`.
fn retagged(bytes: &[u8], from: u32, to: u32) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    let word = |bytes: &[u8], at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
    let entries = word(&bytes, 96 + 8) as usize;
    let at = (0..entries)
        .map(|n| 96 + 16 + n * 16)
        .find(|&at| word(&bytes, at) == from)
        .expect("the tag is in the signature header");
    bytes[at..at + 4].copy_from_slice(&to.to_be_bytes());
    bytes
}

#[test]
fn a_signature_header_tag_this_crate_does_not_rewrite_is_refused() {
    let signer = signer();
    let input = unsigned();
    // 999 and 279: the rpm v6 form; 274: file signatures; 4242: unknown
    for tag in [999, 279, 274, 4242] {
        assert_eq!(
            sign_package(&retagged(&input, 1008, tag), &signer, &ASK),
            Err(Refused::FormUnsupported),
            "tag {tag}"
        );
    }
    assert_eq!(signer.calls.get(), 0);
}

#[test]
fn a_signer_failure_passes_through_and_yields_no_bytes() {
    let mut signer = signer();
    signer.refuse = Some("vault-locked");
    let refused = sign_package(&unsigned(), &signer, &ASK);
    assert_eq!(refused, Err(Refused::Signer("vault-locked".to_owned())));
    assert_eq!(refused.unwrap_err().code(), "signer");
    assert_eq!(signer.calls.get(), 1);
}

#[test]
fn an_answer_that_is_not_one_signature_packet_is_unusable() {
    let good = signer();
    let packet = good.sign(b"any region").unwrap();
    let mut signer = signer();
    for answer in [
        Vec::new(),
        b"-----BEGIN PGP SIGNATURE-----".to_vec(),
        [packet.clone(), packet.clone()].concat(),
        [packet.clone(), vec![0]].concat(),
        packet[..packet.len() - 1].to_vec(),
    ] {
        signer.answer = Some(answer);
        assert_eq!(
            sign_package(&unsigned(), &signer, &ASK),
            Err(Refused::SignatureUnusable)
        );
    }
    signer.answer = Some(packet);
    assert!(
        sign_package(&unsigned(), &signer, &ASK).is_ok(),
        "the packet alone is taken"
    );
}

#[test]
fn a_cut_or_hostile_input_is_refused_without_a_panic_and_without_the_signer() {
    let probe = signer();
    let input = unsigned();
    sign_package(&input, &probe, &ASK).unwrap();
    let region = probe.region.borrow().clone();
    // every cut inside the lead and the two headers (a cut payload is not read here; the payload digest is the rpm tool's check)
    let header_end = input
        .windows(region.len())
        .position(|w| w == region)
        .unwrap()
        + region.len();
    let signer = signer();
    for length in 0..header_end {
        let refused = sign_package(&input[..length], &signer, &ASK);
        assert!(
            matches!(refused, Err(Refused::Unreadable | Refused::TooLarge)),
            "cut at {length}: {refused:?}"
        );
    }
    assert_eq!(signer.calls.get(), 0);
    assert_eq!(
        sign_package(b"not a package at all", &signer, &ASK),
        Err(Refused::Unreadable)
    );
    // a signature header whose data is larger than the reader's default bound (64 MiB)
    let mut big = input[..96].to_vec();
    big.extend([0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0]);
    big.extend(0u32.to_be_bytes());
    big.extend((64 * 1024 * 1024 + 8u32).to_be_bytes());
    big.resize(big.len() + 64 * 1024 * 1024 + 8, 0);
    assert_eq!(sign_package(&big, &signer, &ASK), Err(Refused::TooLarge));
    // over the ceiling: the length alone decides (zeroed pages, never touched)
    let over = vec![0u8; usize::try_from(SIGN_CEILING).unwrap() + 1];
    assert_eq!(sign_package(&over, &signer, &ASK), Err(Refused::TooLarge));
    assert_eq!(signer.calls.get(), 0);
}
