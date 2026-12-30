//! Pattern: Value Object - the numbers of the header tags the reader looks at (the `rpm` tool's `rpmtag.h`; the signature header has its own numbering).

pub(crate) const NAME: u32 = 1000;
pub(crate) const VERSION: u32 = 1001;
pub(crate) const RELEASE: u32 = 1002;
pub(crate) const EPOCH: u32 = 1003;
pub(crate) const SUMMARY: u32 = 1004;
pub(crate) const DESCRIPTION: u32 = 1005;
pub(crate) const LICENSE: u32 = 1014;
pub(crate) const URL: u32 = 1020;
pub(crate) const OS: u32 = 1021;
pub(crate) const ARCH: u32 = 1022;
pub(crate) const OLD_FILE_NAMES: u32 = 1027;
pub(crate) const FILE_SIZES: u32 = 1028;
pub(crate) const FILE_MODES: u32 = 1030;
pub(crate) const FILE_DIGESTS: u32 = 1035;
pub(crate) const FILE_LINK_TARGETS: u32 = 1036;
pub(crate) const FILE_FLAGS: u32 = 1037;
pub(crate) const FILE_OWNERS: u32 = 1039;
pub(crate) const FILE_GROUPS: u32 = 1040;
pub(crate) const LONG_FILE_SIZES: u32 = 5008;
pub(crate) const FILE_CAPABILITIES: u32 = 5010;
pub(crate) const DIR_INDEXES: u32 = 1116;
pub(crate) const BASE_NAMES: u32 = 1117;
pub(crate) const DIR_NAMES: u32 = 1118;
pub(crate) const PAYLOAD_FORMAT: u32 = 1124;
pub(crate) const PAYLOAD_COMPRESSOR: u32 = 1125;
pub(crate) const FILE_DIGEST_ALGORITHM: u32 = 5011;

/// The three tags of one relation list: names, versions, flags.
#[derive(Clone, Copy)]
pub(crate) struct Triple {
    pub(crate) name: u32,
    pub(crate) version: u32,
    pub(crate) flags: u32,
}

pub(crate) const REQUIRES: Triple = Triple {
    name: 1049,
    version: 1050,
    flags: 1048,
};
pub(crate) const RECOMMENDS: Triple = Triple {
    name: 5046,
    version: 5047,
    flags: 5048,
};
pub(crate) const PROVIDES: Triple = Triple {
    name: 1047,
    version: 1113,
    flags: 1112,
};
pub(crate) const OBSOLETES: Triple = Triple {
    name: 1090,
    version: 1115,
    flags: 1114,
};
pub(crate) const CONFLICTS: Triple = Triple {
    name: 1054,
    version: 1055,
    flags: 1053,
};

/// The tags of the signature header that carry digests and sizes.
pub(crate) const SIG_SIZE: u32 = 1000;
pub(crate) const SIG_MD5: u32 = 1004;
pub(crate) const SIG_PAYLOAD_SIZE: u32 = 1007;
pub(crate) const SIG_SHA1: u32 = 269;
pub(crate) const SIG_LONG_SIZE: u32 = 270;
pub(crate) const SIG_LONG_PAYLOAD_SIZE: u32 = 271;
pub(crate) const SIG_SHA256: u32 = 273;

/// The tags of the signature header that only the signature insertion (feature `sign`) writes or judges.
#[cfg(feature = "sign")]
pub(crate) const SIG_REGION: u32 = 62;
#[cfg(feature = "sign")]
pub(crate) const SIG_DSA: u32 = 267;
#[cfg(feature = "sign")]
pub(crate) const SIG_RSA: u32 = 268;
#[cfg(feature = "sign")]
pub(crate) const SIG_OPENPGP: u32 = 278;
#[cfg(feature = "sign")]
pub(crate) const SIG_PGP: u32 = 1002;
#[cfg(feature = "sign")]
pub(crate) const SIG_GPG: u32 = 1005;
#[cfg(feature = "sign")]
pub(crate) const SIG_RESERVED_SPACE: u32 = 1008;

/// The script tags that run as root: (script tag, interpreter tag) of each kind, in the order of [`crate::ScriptKind`].
pub(crate) const SCRIPTS: [(u32, u32); 10] = [
    (1023, 1085),
    (1024, 1086),
    (1025, 1087),
    (1026, 1088),
    (1151, 1153),
    (1152, 1154),
    (1079, 1091),
    (1065, 1092),
    (5066, 5067),
    (5076, 5077),
];
