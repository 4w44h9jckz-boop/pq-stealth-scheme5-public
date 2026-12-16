//! Channel descriptors: a registry entry that commits to what a recipient accepts on its
//! channels, and optionally to its keys.
//!
//! Specified by `spec/ERC-DDDD-channel-descriptors.md`. A bare section number in this module is
//! that document's.
//!
//! In `spec/ARCHITECTURE.md`'s terms this is A, the registry, and E, the suites. ERC-WWWW §3's
//! schemeId 5 entry gets a second form. It holds a SHA-256 commitment to a descriptor and a URI
//! instead of the list of base schemes:
//!
//! ```text
//! list form       : b_1 || ... || b_k                            ERC-WWWW §3
//! descriptor form : 0x00 || 0x01 || SHA256(descriptor) || uri    34 + |uri| B, §2
//! descriptor      : 0x01 || record || ... || record              records in increasing byte order, §3
//! record          : type || u16be(|value|) || value
//! ```
//!
//! A descriptor lists suites, each a key source and a usage profile the recipient accepts on
//! that key source's channels; delivery mechanisms its scanner reads a key source's openings
//! from; and, optionally, a key source's keys, so that they need not be stored on chain. A
//! sender obtains the descriptor from the URI or anywhere else and checks it against the
//! commitment ([`Descriptor::verified`]), so whoever serves it can withhold it but cannot
//! substitute it. The list form reads as the descriptor of its suites ([`Descriptor::of_list`]),
//! so a sender decides from one [`Descriptor`] whichever form the entry has ([`read`]).
//!
//! # Example
//!
//! ```
//! use pqsa_channel::descriptor::{self, Descriptor, KeySource, Mechanism, Profile, Record};
//! use pqsa_channel::scheme3;
//!
//! # fn main() -> Result<(), pqsa_core::Error> {
//! // Public example seed.
//! let seed = (0u8..128).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect::<Vec<_>>();
//! let (meta, _, _) = scheme3::keygen(&seed)?;
//!
//! // Recipient: SAP on ERC-8441's channels, openings in the blob form too, and the keys in the
//! // descriptor rather than in a schemeId 3 registration.
//! let published = Descriptor::new([
//!     Record::suite(KeySource::SCHEME_3, Profile::SAP),
//!     Record::delivery(KeySource::SCHEME_3, Mechanism::BLOB),
//!     Record::keys(KeySource::SCHEME_3, &meta.to_bytes()),
//! ])?;
//! let bytes = published.to_bytes();
//! let entry = descriptor::entry(&bytes, "")?; // registerKeys(5, entry), 34 B
//!
//! // Sender: the entry from the registry, a copy of the descriptor from anywhere.
//! let read = descriptor::read(&entry, [bytes.as_slice()]).expect("a committed copy");
//! assert!(read.accepts(KeySource::SCHEME_3, Profile::SAP));
//! assert!(read.delivers(KeySource::SCHEME_3, Mechanism::BLOB));
//! assert_eq!(read.meta_address(), Some(meta));
//!
//! // A copy that is not the committed one is refused.
//! let other = Descriptor::new([Record::suite(KeySource::SCHEME_3, Profile::SAP)])?.to_bytes();
//! assert!(descriptor::read(&entry, [other.as_slice()]).is_err());
//! # Ok(())
//! # }
//! ```

use pqsa_core::Error;
use sha2::{Digest, Sha256};

use crate::sap;
use crate::scheme3::MetaAddress;

/// The first byte of an entry in the descriptor form. A list-form entry never contains it
/// (ERC-WWWW §3, item 2). §2.
pub const ENTRY_MARKER: u8 = 0x00;

/// The descriptor form's version, its second byte. §2.
pub const ENTRY_VERSION: u8 = 0x01;

/// A SHA-256 commitment to a descriptor.
pub type Commitment = [u8; 32];

/// The entry's length before the URI: marker, version and commitment. §2.
pub const ENTRY_HEADER_BYTES: usize = 2 + 32;

/// The longest URI an entry may carry. §2.
pub const MAX_URI_BYTES: usize = 256;

/// A descriptor's first byte, its format. §3.
pub const FORMAT: u8 = 0x01;

/// The longest descriptor, format byte included. §3.
pub const MAX_DESCRIPTOR_BYTES: usize = 16_384;

/// A record's type and length, before its value. §3.
pub const RECORD_HEADER_BYTES: usize = 3;

/// Record type: a suite, a key source and a usage profile on its channels. §4.
pub const SUITE: u8 = 0x01;

/// Record type: a key source's keys. §4.
pub const KEYS: u8 = 0x02;

/// Record type: a delivery mechanism for a key source's openings. §4.
pub const DELIVERY: u8 = 0x03;

/// The lowest record type a reader that does not know it skips. Below it, an unknown type
/// makes the descriptor unsupported. §3.
pub const FIRST_SKIPPABLE: u8 = 0x80;

/// A key source's identifier. Below `0x0100`, the ERC-5564 `schemeId` of the same value. §5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeySource(pub u16);

impl KeySource {
    /// ERC-8441's keys, the key source of ERC-KKKK.
    pub const SCHEME_3: Self = Self(3);

    /// The key source of ERC-5564 `schemeId` `scheme_id`.
    #[must_use]
    pub const fn of_scheme(scheme_id: u8) -> Self {
        Self(scheme_id as u16)
    }

    /// Whether a record may name it: not 0, and not 5, which is SAP's `schemeId`. §5.
    #[must_use]
    pub fn is_valid(self) -> bool {
        self.0 != 0 && u64::from(self.0) != sap::SCHEME_ID
    }
}

/// A usage profile's identifier. Below `0x0100`, the ERC-5564 `schemeId` of the same value. §5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Profile(pub u16);

impl Profile {
    /// SAP, ERC-WWWW: `schemeId` 5's payment stream and its reply stream.
    pub const SAP: Self = Self(5);
    /// Encrypted notes, ERC-NNNN, which have no `schemeId`.
    pub const NOTES: Self = Self(0x0100);
}

/// A delivery mechanism's identifier. §5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mechanism(pub u16);

impl Mechanism {
    /// ERC-BBBB's blob form, for ERC-8441's openings.
    pub const BLOB: Self = Self(1);
}

/// Why a sender acts as if the recipient had no entry. Each means the same to a sender (§6):
/// the variants differ only to say why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// Breaks a rule of §2, §3 or §4, or is empty.
    Malformed,
    /// An entry version, a descriptor format or a record type below [`FIRST_SKIPPABLE`] that
    /// this implementation does not know.
    Unsupported,
    /// No copy at hand whose SHA-256 is the entry's commitment.
    NotCommitted,
}

/// A schemeId 5 registry entry, in either form. §2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry<'a> {
    /// ERC-WWWW §3's list of base schemes, well formed.
    List(&'a [u8]),
    /// A commitment to a descriptor, and where to fetch it. An empty URI names no place.
    Committed {
        /// `SHA256(descriptor)`.
        commitment: Commitment,
        /// Printable ASCII, at most [`MAX_URI_BYTES`].
        uri: &'a str,
    },
}

impl<'a> Entry<'a> {
    /// Read a registry entry. §2.
    ///
    /// # Errors
    ///
    /// [`Invalid::Malformed`] for an empty entry, a malformed list, a descriptor form shorter
    /// than [`ENTRY_HEADER_BYTES`], or a URI too long or with a byte outside `0x21..=0x7e`;
    /// [`Invalid::Unsupported`] for a descriptor form of another version.
    pub fn parse(entry: &'a [u8]) -> Result<Self, Invalid> {
        match entry.first() {
            None => Err(Invalid::Malformed),
            Some(&ENTRY_MARKER) => {
                let version = *entry.get(1).ok_or(Invalid::Malformed)?;
                if version != ENTRY_VERSION {
                    return Err(Invalid::Unsupported);
                }
                let commitment = entry
                    .get(2..ENTRY_HEADER_BYTES)
                    .ok_or(Invalid::Malformed)?
                    .try_into()
                    .map_err(|_| Invalid::Malformed)?;
                let uri = uri(&entry[ENTRY_HEADER_BYTES..]).ok_or(Invalid::Malformed)?;
                Ok(Self::Committed { commitment, uri })
            }
            Some(_) => sap::base_schemes(entry)
                .map(Self::List)
                .ok_or(Invalid::Malformed),
        }
    }
}

fn uri(bytes: &[u8]) -> Option<&str> {
    let printable = bytes.len() <= MAX_URI_BYTES && bytes.iter().all(|b| (0x21..=0x7e).contains(b));
    printable.then(|| std::str::from_utf8(bytes).ok()).flatten()
}

/// `SHA256(descriptor)`, the commitment an entry holds. §2.
#[must_use]
pub fn commitment(descriptor: &[u8]) -> Commitment {
    Sha256::digest(descriptor).into()
}

/// The descriptor-form entry for ERC-6538 `registerKeys(5, entry)`. §2, §7.
///
/// # Errors
///
/// [`Error::Malformed`] if `descriptor` is not one this implementation reads in full, or
/// `uri` is longer than [`MAX_URI_BYTES`] or has a byte outside `0x21..=0x7e`.
pub fn entry(descriptor: &[u8], uri_text: &str) -> Result<Vec<u8>, Error> {
    Descriptor::from_bytes(descriptor).map_err(|_| Error::Malformed)?;
    uri(uri_text.as_bytes()).ok_or(Error::Malformed)?;
    Ok([
        &[ENTRY_MARKER, ENTRY_VERSION][..],
        &commitment(descriptor),
        uri_text.as_bytes(),
    ]
    .concat())
}

/// The descriptor a sender acts on, given the recipient's schemeId 5 entry and the copies of
/// the descriptor at hand, from the URI, a cache, a mirror or the recipient. §6.
///
/// A list-form entry reads as [`Descriptor::of_list`], and `copies` are not consulted. A
/// descriptor-form entry reads as the first copy whose SHA-256 is its commitment; the others
/// are discarded.
///
/// # Errors
///
/// As [`Entry::parse`], [`Descriptor::verified`] and [`Descriptor::from_bytes`]. On any of them
/// a sender acts as if the recipient had no schemeId 5 entry (§6).
pub fn read<'c>(
    entry: &[u8],
    copies: impl IntoIterator<Item = &'c [u8]>,
) -> Result<Descriptor, Invalid> {
    match Entry::parse(entry)? {
        Entry::List(bases) => Descriptor::of_list(bases).ok_or(Invalid::Malformed),
        Entry::Committed { commitment: c, .. } => copies
            .into_iter()
            .find(|copy| commitment(copy) == c)
            .ok_or(Invalid::NotCommitted)
            .and_then(Descriptor::from_bytes),
    }
}

/// One record: a type and its value. §3, §4.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Record {
    /// The record's type: [`SUITE`], [`KEYS`], [`DELIVERY`], or another.
    pub kind: u8,
    /// The value, at most what [`MAX_DESCRIPTOR_BYTES`] leaves room for.
    pub value: Vec<u8>,
}

impl Record {
    /// A suite: the recipient accepts `profile` on channels opened under `source`. §4.
    #[must_use]
    pub fn suite(source: KeySource, profile: Profile) -> Self {
        Self::pair(SUITE, source, profile.0)
    }

    /// A delivery mechanism the recipient's scanner reads `source`'s openings from. §4.
    #[must_use]
    pub fn delivery(source: KeySource, mechanism: Mechanism) -> Self {
        Self::pair(DELIVERY, source, mechanism.0)
    }

    /// `source`'s keys: the bytes the recipient would register under it with ERC-6538. §4.
    #[must_use]
    pub fn keys(source: KeySource, keys: &[u8]) -> Self {
        Self {
            kind: KEYS,
            value: [&source.0.to_be_bytes()[..], keys].concat(),
        }
    }

    fn pair(kind: u8, source: KeySource, id: u16) -> Self {
        Self {
            kind,
            value: [source.0.to_be_bytes(), id.to_be_bytes()].concat(),
        }
    }

    /// `type ‖ u16be(|value|) ‖ value`. §3.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let len = u16::try_from(self.value.len()).unwrap_or(u16::MAX);
        [&[self.kind][..], &len.to_be_bytes(), &self.value].concat()
    }

    fn source(&self) -> KeySource {
        KeySource(u16::from_be_bytes([self.value[0], self.value[1]]))
    }

    fn second(&self) -> u16 {
        u16::from_be_bytes([self.value[2], self.value[3]])
    }

    /// Check a record against §4. Unknown types below [`FIRST_SKIPPABLE`] are unsupported, and
    /// those from it are accepted unread.
    fn check(&self) -> Result<(), Invalid> {
        match self.kind {
            SUITE | DELIVERY => {
                let well_formed =
                    self.value.len() == 4 && self.source().is_valid() && self.second() != 0;
                well_formed.then_some(()).ok_or(Invalid::Malformed)
            }
            KEYS => {
                if self.value.len() < 3 || !self.source().is_valid() {
                    return Err(Invalid::Malformed);
                }
                if self.source() == KeySource::SCHEME_3
                    && MetaAddress::from_bytes(&self.value[2..]).is_none()
                {
                    return Err(Invalid::Malformed);
                }
                Ok(())
            }
            kind if kind < FIRST_SKIPPABLE => Err(Invalid::Unsupported),
            _ => Ok(()),
        }
    }
}

/// A descriptor: its records in canonical order. §3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    records: Vec<Record>,
}

impl Descriptor {
    /// A descriptor of `records`, in canonical order.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if a record breaks §4, two records are equal, a key source has two
    /// [`KEYS`] records, a type below [`FIRST_SKIPPABLE`] is not one of §4's, or the encoding
    /// would exceed [`MAX_DESCRIPTOR_BYTES`].
    pub fn new(records: impl IntoIterator<Item = Record>) -> Result<Self, Error> {
        let mut records: Vec<Record> = records.into_iter().collect();
        records.sort_by_key(Record::to_bytes);
        let descriptor = Self { records };
        Self::from_bytes(&descriptor.to_bytes()).map_err(|_| Error::Malformed)
    }

    /// The descriptor a list-form entry reads as: a [`SUITE`] record of SAP on each listed base
    /// scheme, and nothing else. [`None`] if `bases` is not a well-formed list (ERC-WWWW §3).
    #[must_use]
    pub fn of_list(bases: &[u8]) -> Option<Self> {
        let bases = sap::base_schemes(bases)?;
        Self::new(
            bases
                .iter()
                .map(|&b| Record::suite(KeySource::of_scheme(b), Profile::SAP)),
        )
        .ok()
    }

    /// Read a descriptor. §3, §4.
    ///
    /// # Errors
    ///
    /// [`Invalid::Unsupported`] for another format or a record type below
    /// [`FIRST_SKIPPABLE`] that §4 does not define; [`Invalid::Malformed`] for anything else
    /// that breaks §3 or §4: an empty or oversized descriptor, a truncated record, records out
    /// of order or repeated, a record of the wrong length or naming a reserved identifier, two
    /// [`KEYS`] records for one key source, or ERC-8441 keys that fail ERC-8441's checks.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Invalid> {
        let (&format, mut rest) = bytes.split_first().ok_or(Invalid::Malformed)?;
        if format != FORMAT {
            return Err(Invalid::Unsupported);
        }
        if bytes.len() > MAX_DESCRIPTOR_BYTES {
            return Err(Invalid::Malformed);
        }
        let mut records: Vec<Record> = Vec::new();
        while !rest.is_empty() {
            let header = rest.get(..RECORD_HEADER_BYTES).ok_or(Invalid::Malformed)?;
            let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
            let end = RECORD_HEADER_BYTES + len;
            let encoded = rest.get(..end).ok_or(Invalid::Malformed)?;
            if records
                .last()
                .is_some_and(|last| last.to_bytes().as_slice() >= encoded)
            {
                return Err(Invalid::Malformed);
            }
            let record = Record {
                kind: header[0],
                value: encoded[RECORD_HEADER_BYTES..].to_vec(),
            };
            record.check()?;
            let repeated_keys = record.kind == KEYS
                && records
                    .iter()
                    .any(|r| r.kind == KEYS && r.source() == record.source());
            if repeated_keys {
                return Err(Invalid::Malformed);
            }
            records.push(record);
            rest = &rest[end..];
        }
        Ok(Self { records })
    }

    /// Read `bytes` as the descriptor the commitment `expected` names. §6.
    ///
    /// # Errors
    ///
    /// [`Invalid::NotCommitted`] if `SHA256(bytes)` is not `expected`: discard this copy and
    /// try another. Otherwise as [`Self::from_bytes`].
    pub fn verified(expected: &Commitment, bytes: &[u8]) -> Result<Self, Invalid> {
        if commitment(bytes) != *expected {
            return Err(Invalid::NotCommitted);
        }
        Self::from_bytes(bytes)
    }

    /// The canonical encoding, `0x01` and the records in increasing byte order. §3.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![FORMAT];
        for record in &self.records {
            out.extend(record.to_bytes());
        }
        out
    }

    /// `SHA256` of [`Self::to_bytes`], the commitment an entry holds for it. §2.
    #[must_use]
    pub fn commitment(&self) -> Commitment {
        commitment(&self.to_bytes())
    }

    /// The records, in canonical order, including any of a type this implementation skips.
    #[must_use]
    pub fn records(&self) -> &[Record] {
        &self.records
    }

    /// Whether the recipient accepts `profile` on channels opened under `source`. A sender
    /// MUST NOT start a stream of a profile on a channel unless this holds. §6.
    #[must_use]
    pub fn accepts(&self, source: KeySource, profile: Profile) -> bool {
        self.records.contains(&Record::suite(source, profile))
    }

    /// Whether the recipient's scanner reads `source`'s openings carried by `mechanism`. A
    /// sender MUST NOT use a mechanism other than the key source's own form unless this holds.
    /// §6.
    #[must_use]
    pub fn delivers(&self, source: KeySource, mechanism: Mechanism) -> bool {
        self.records.contains(&Record::delivery(source, mechanism))
    }

    /// `source`'s keys, if the descriptor carries them. A sender that opens a channel under
    /// `source` uses these, and otherwise the recipient's registration under `source`. §6.
    #[must_use]
    pub fn keys(&self, source: KeySource) -> Option<&[u8]> {
        self.records
            .iter()
            .find(|r| r.kind == KEYS && r.source() == source)
            .map(|r| &r.value[2..])
    }

    /// The ERC-8441 meta-address the descriptor carries, checked when it was read. §4.
    #[must_use]
    pub fn meta_address(&self) -> Option<MetaAddress> {
        self.keys(KeySource::SCHEME_3)
            .and_then(MetaAddress::from_bytes)
    }
}
