//! schemeId 5: a pairwise stealth-address channel. A sender and a recipient who already share
//! a 32-byte channel key pay each other with one-byte memos.
//!
//! Specification: `spec/ERC-WWWW-schemeid5.md`. §1 gives the offset and the view tag, §2 the
//! channel, §3 the schemeId 3 profile that opens channels, §4 the wire format.
//!
//! This module is the channel, and it does not know how the channel key was agreed. A profile
//! (§2.1) hands it a channel key and the recipient's spending point:
//! [`SenderChannel::new`] on the sender's side, [`ScannerChannels::open`] on the recipient's.
//! [`scheme3`] is the profile for ERC-8441's schemeId 3: every schemeId 3 payment opens a
//! channel, and its announcement is unchanged.
//!
//! | | opening | later payments | account |
//! |---|---|---|---|
//! | schemeId 3 profile | a schemeId 3 payment, 1 602 B, unchanged | **1 B** memo, the view tag | plain EOA |
//!
//! # Role separation
//!
//! §2.6 requires that a scanner's channel state cannot hold a channel opened as a sender: the
//! channel key is symmetric, so a sender's own memos match its own derivation, and a shared
//! list reports the counterparty's funds as the user's own. [`SenderChannel`] and
//! [`ScannerChannel`] are different types with no conversion between them, and the
//! persistence path is role-tagged: each `to_bytes` writes its role first and each
//! `from_bytes` refuses the other role. The tag catches a wrong file being restored; it cannot
//! stop a holder of the secrets from relabelling them on purpose.
//!
//! # Example
//!
//! ```
//! use pqsa_channel::{ScannerChannels, scheme3};
//! use zeroize::Zeroizing;
//!
//! # fn main() -> Result<(), pqsa_core::Error> {
//! // Public example seed.
//! let seed = Zeroizing::new((0u8..128).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect::<Vec<_>>());
//! let (meta, master, tracking) = scheme3::keygen(&seed)?;
//!
//! // Sender: a schemeId 3 payment, which also opens a channel, then a memo on the channel.
//! let (opening, mut channel) = scheme3::open_random(&meta)?;
//! let memo = channel.pay()?;
//!
//! // Recipient: bind the tracking key once, then scan.
//! let scanner = scheme3::bind(&tracking, &meta)?;
//! let mut book = ScannerChannels::default();
//! let base = scheme3::admit(&mut book, &scanner, &opening).expect("ours");
//! let later = book.match_memo(&memo).expect("ours");
//! assert_eq!((base.counter, later.counter), (0, 1));
//!
//! let key = pqsa_channel::spend_key(&master, &later)?;
//! assert_eq!(pqsa_channel::spend_key_bytes(&key).len(), 32);
//! # Ok(())
//! # }
//! ```

use std::collections::{BTreeMap, BTreeSet};

use pqsa_core::{Bytes32, Error, VIEW_TAG_BYTES};
use pqsa_ec::CompressedPoint;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The ERC-5564 `schemeId` this crate implements. Not reserved with the ERC-5564 authors.
pub const SCHEME_ID: u64 = 5;

/// Human-readable name, for vectors, test output and the deterministic seed stream. Never
/// parsed, but changing it changes the seeds [`pqsa_core::SenderState`] draws.
pub const NAME: &str = "schemeId 5 (pairwise channel)";

/// Width of the per-payment counter in the payment-secret derivation. It is never published.
/// §2.2. `u128::to_be_bytes` is exactly this encoding.
pub const COUNTER_BYTES: usize = 16;
const _: () = assert!(COUNTER_BYTES == core::mem::size_of::<u128>());

/// The counter of a channel's first memo. Counter 0 is never a memo: the payment that opened
/// the channel belongs to its base scheme. §2.2.
pub const FIRST_MEMO_COUNTER: u128 = 1;

/// §2.5's `SCAN_LOOKAHEAD`: how far above the highest matched counter a scanner tries, and how
/// far below it it still accepts a memo that arrived out of order.
pub const SCAN_LOOKAHEAD: usize = 20;

/// The reference's operational ceiling on a scanner's window. Not normative: §2.5 lets a
/// scanner use a larger window, and this bound only stops a corrupt local record from
/// demanding a huge allocation before any policy sees it.
pub const SCAN_LOOKAHEAD_MAX: usize = 1 << 16;

/// Role tag for persisted SENDER state. §2.6. First byte of [`SenderChannel::to_bytes`].
pub const ROLE_SENDER: u8 = 0x01;
/// Role tag for persisted SCANNER state. §2.6. First byte of [`ScannerChannel::to_bytes`].
pub const ROLE_SCANNER: u8 = 0x02;

/// Offset domain separator. §1.
const DS_OFFSET: &[u8] = b"pq-stealth/offset/v1";
/// View-tag domain separator. §1.
const DS_VIEWTAG: &[u8] = b"pq-stealth/view-tag/v1";
/// The payment-secret domain separator. §2.2.
pub const DS_PAYMENT: &[u8] = b"pq-stealth/pairwise-payment/v1";

/// One-time spending key with redacted `Debug` and cleanup on drop.
pub type SpendKey = SecretBox<Bytes32>;

/// Borrow a [`SpendKey`]'s 32 bytes for a secp256k1 ECDSA signer. Keep the owner alive.
#[must_use]
pub fn spend_key_bytes(k: &SpendKey) -> &[u8] {
    k.expose_secret()
}

/// The recipient's spending secret: the `spending_sk` of the base scheme whose `spending_pk`
/// the channel's addresses are derived from (§2.1). Never delegated.
#[derive(Clone)]
pub struct Master {
    /// Scalar every one-time key is offset from.
    pub spending_seed: Zeroizing<Bytes32>,
}

// ------------------------------------------------------------------------------------------
// §1: offset and view tag. §2.2: payment secret.
// ------------------------------------------------------------------------------------------

/// `SHA256(DS_viewtag ‖ ss)[0]`. Does not compute the offset. §1.
#[must_use]
pub fn view_tag_of(ss: &Bytes32) -> [u8; VIEW_TAG_BYTES] {
    let mut h = Sha256::new();
    h.update(DS_VIEWTAG);
    h.update(ss);
    let digest = Zeroizing::new(h.finalize());
    let mut tag = [0u8; VIEW_TAG_BYTES];
    tag.copy_from_slice(&digest[..VIEW_TAG_BYTES]);
    tag
}

/// `H(ss)`: `SHA256(DS_offset ‖ ss)` read big-endian, if `0 < base < n`. §1.
///
/// # Errors
///
/// [`Error::NoValidScalar`] if `base` is 0 or at least `n` (probability about 2⁻¹²⁸). Nothing
/// is reduced mod `n` and nothing is retried.
pub fn offset_of(ss: &Bytes32) -> Result<Zeroizing<Bytes32>, Error> {
    let mut h = Sha256::new();
    h.update(DS_OFFSET);
    h.update(ss);
    let digest = Zeroizing::new(h.finalize());
    let mut base = Zeroizing::new([0u8; 32]);
    base.copy_from_slice(&digest);
    pqsa_ec::validate_scalar(&base)?;
    Ok(base)
}

/// `ss_i = SHA256("pq-stealth/pairwise-payment/v1" ‖ k_pairwise ‖ u128be(i))`. §2.2.
///
/// Memos use counters 1 and up. The counter is derived on both sides and never published.
#[must_use]
pub fn payment_secret(k_pairwise: &Bytes32, counter: u128) -> Zeroizing<Bytes32> {
    let mut h = Sha256::new();
    h.update(DS_PAYMENT);
    h.update(k_pairwise);
    h.update(counter.to_be_bytes());
    let digest = Zeroizing::new(h.finalize());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

/// `spending_pk + H(ss)·G` and its address. §1.
pub(crate) fn stealth_address_of(
    spending: &CompressedPoint,
    ss: &Bytes32,
) -> Result<[u8; 20], Error> {
    let offset = offset_of(ss)?;
    let offset_point = pqsa_ec::public_point(&offset)?;
    let stealth = pqsa_ec::add_points(spending, &offset_point)?;
    Ok(pqsa_ec::address_of(&stealth))
}

/// The view tag and address of the payment at `counter`. §2.2.
///
/// # Errors
///
/// [`Error::NoValidScalar`] if `H(ss_counter)` fails its range check.
pub fn payment_at(
    k_pairwise: &Bytes32,
    counter: u128,
    spending: &CompressedPoint,
) -> Result<([u8; VIEW_TAG_BYTES], [u8; 20]), Error> {
    let ss = payment_secret(k_pairwise, counter);
    Ok((view_tag_of(&ss), stealth_address_of(spending, &ss)?))
}

// ------------------------------------------------------------------------------------------
// Discovery, §2.3
// ------------------------------------------------------------------------------------------

/// The base schemes a recipient's schemeId 5 registry entry lists, if the entry is well formed:
/// one byte per `schemeId`, at least one, strictly increasing, none of them 0 or 5. §2.3.
///
/// [`None`] for an empty entry (unregistered) and for every malformed one. A sender treats
/// both the same way: no memos.
#[must_use]
pub fn base_schemes(entry: &[u8]) -> Option<&[u8]> {
    let well_formed = !entry.is_empty()
        && entry.windows(2).all(|w| w[0] < w[1])
        && !entry.iter().any(|&b| b == 0 || u64::from(b) == SCHEME_ID);
    well_formed.then_some(entry)
}

/// Whether a sender may send memos on a channel opened under `base`, given the recipient's
/// schemeId 5 registry entry. §2.3.
#[must_use]
pub fn accepts_memos(entry: &[u8], base: u64) -> bool {
    base_schemes(entry).is_some_and(|list| list.iter().any(|&b| u64::from(b) == base))
}

/// The registry entry for ERC-6538 `registerKeys(5, entry)`, listing `bases`. §2.3.
///
/// # Errors
///
/// [`Error::Malformed`] if `bases` is empty, not strictly increasing, contains 0 or 5, or names
/// a `schemeId` above 255.
pub fn registry_entry(bases: &[u64]) -> Result<Vec<u8>, Error> {
    let entry = bases
        .iter()
        .map(|&b| u8::try_from(b).map_err(|_| Error::Malformed))
        .collect::<Result<Vec<u8>, Error>>()?;
    base_schemes(&entry).ok_or(Error::Malformed)?;
    Ok(entry)
}

// ------------------------------------------------------------------------------------------
// Wire format, §4
// ------------------------------------------------------------------------------------------

/// A payment on a channel: the view tag and the address, nothing else. §2.4.
///
/// No field carries the counter: both sides derive it, and a scanner finds it by trying the
/// counters of its window (§2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Memo {
    /// `metadata[0]`: the view tag of this payment.
    pub view_tag: [u8; VIEW_TAG_BYTES],
    /// ERC-5564 `stealthAddress`: the address this payment derives.
    pub stealth_address: [u8; 20],
}

impl Memo {
    /// `(stealthAddress, ephemeralPubKey, metadata)` for `announce(5, …)`: an empty
    /// `ephemeralPubKey` and the view tag alone. ERC-5564's token metadata, if any, is the
    /// caller's to append. §4.
    #[must_use]
    pub fn to_bytes(&self) -> ([u8; 20], Vec<u8>, Vec<u8>) {
        (self.stealth_address, Vec::new(), self.view_tag.to_vec())
    }

    /// Parse ERC-5564 event fields. [`None`] for every shape §2.8 makes a skip: `metadata`
    /// empty, or `ephemeralPubKey` not empty. Bytes after `metadata[0]` are ignored.
    #[must_use]
    pub fn from_bytes(
        stealth_address: &[u8; 20],
        ephemeral_pub_key: &[u8],
        metadata: &[u8],
    ) -> Option<Self> {
        if !ephemeral_pub_key.is_empty() {
            return None;
        }
        Some(Self {
            view_tag: metadata.get(..VIEW_TAG_BYTES)?.try_into().ok()?,
            stealth_address: *stealth_address,
        })
    }

    /// [`Self::from_bytes`], after checking the event's `schemeId`. Any other `schemeId` is
    /// [`None`]: it is not processed under this scheme's rules (§2.8).
    #[must_use]
    pub fn from_event(
        scheme_id: u64,
        stealth_address: &[u8; 20],
        ephemeral_pub_key: &[u8],
        metadata: &[u8],
    ) -> Option<Self> {
        if scheme_id != SCHEME_ID {
            return None;
        }
        Self::from_bytes(stealth_address, ephemeral_pub_key, metadata)
    }
}

// ------------------------------------------------------------------------------------------
// Sender, §2.4
// ------------------------------------------------------------------------------------------

/// A channel as the SENDER holds it. Cannot be scanned with. §2.6.
#[derive(Clone)]
pub struct SenderChannel {
    k_pairwise: Zeroizing<Bytes32>,
    spending: CompressedPoint,
    /// The next unused counter. Persist it before announcing (§2.4).
    next: u128,
}

impl SenderChannel {
    /// The sender's side of a channel a profile has just opened (§2.1): the channel key, the
    /// recipient's spending point, and next counter [`FIRST_MEMO_COUNTER`].
    ///
    /// A profile calls this once per opening. Calling it again for the same key restarts the
    /// counter and repeats every address on the channel (§2.4); restore a channel with
    /// [`Self::from_bytes`] instead.
    #[must_use]
    pub fn new(k_pairwise: Zeroizing<Bytes32>, spending: CompressedPoint) -> Self {
        Self {
            k_pairwise,
            spending,
            next: FIRST_MEMO_COUNTER,
        }
    }

    /// Derive the next memo and consume its counter. §2.4.
    ///
    /// A counter whose offset fails §1's range check is skipped, as §2.4 requires, and the
    /// next one is used.
    ///
    /// # Errors
    ///
    /// [`Error::CounterExhausted`] if the counter would reach 2¹²⁸ − 1.
    pub fn pay(&mut self) -> Result<Memo, Error> {
        loop {
            let counter = self.next;
            if counter == u128::MAX {
                return Err(Error::CounterExhausted);
            }
            self.next = counter + 1;
            match payment_at(&self.k_pairwise, counter, &self.spending) {
                Ok((view_tag, stealth_address)) => {
                    return Ok(Memo {
                        view_tag,
                        stealth_address,
                    });
                }
                Err(Error::NoValidScalar) => continue,
                Err(other) => return Err(other),
            }
        }
    }

    /// The next unused counter.
    #[must_use]
    pub fn next_counter(&self) -> u128 {
        self.next
    }

    /// Persisted form, role tag first. 82 bytes:
    /// `0x01 ‖ k_pairwise(32) ‖ spending(33) ‖ next(16, big-endian)`. Secret.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            [
                &[ROLE_SENDER][..],
                self.k_pairwise.as_slice(),
                self.spending.as_bytes(),
                &self.next.to_be_bytes(),
            ]
            .concat(),
        )
    }

    /// Restore from [`Self::to_bytes`]. A scanner record fails at its first byte (§2.6).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on a wrong role or length, an invalid point, or `next = 0`: counter
    /// 0 is never a memo (§2.2).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 82 || bytes[0] != ROLE_SENDER {
            return Err(Error::Malformed);
        }
        let k: Bytes32 = bytes[1..33].try_into().map_err(|_| Error::Malformed)?;
        let spending = pqsa_ec::decode_point(&bytes[33..66])?;
        let next = u128::from_be_bytes(bytes[66..82].try_into().map_err(|_| Error::Malformed)?);
        if next < FIRST_MEMO_COUNTER {
            return Err(Error::Malformed);
        }
        Ok(Self {
            k_pairwise: Zeroizing::new(k),
            spending,
            next,
        })
    }
}

// ------------------------------------------------------------------------------------------
// Scanner, §2.5 and §2.6
// ------------------------------------------------------------------------------------------

/// A matched payment: which channel, which counter, what address, under what secret.
#[derive(Clone)]
pub struct Match {
    /// The derived stealth address, equal to the announced one: the comparison decides (§2.5).
    pub stealth_address: [u8; 20],
    /// The payment secret, for the one-time key: `ss_i` for a memo, and the base scheme's
    /// payment secret for the payment that opened the channel.
    pub shared_secret: Zeroizing<Bytes32>,
    /// Which payment: 0 is the base payment that opened the channel, reported by its profile;
    /// memos are 1 or more.
    pub counter: u128,
    /// The channel the payment is on. As secret as the channel: it derives every payment on it.
    pub channel_key: Zeroizing<Bytes32>,
}

/// A channel as the SCANNER holds it. Cannot be paid from. §2.5, §2.6.
///
/// It keeps the highest matched counter `high` (0 when opened) and the counters it has matched
/// in `(high − L, high]`, where `L` is its lookahead; counter 0 counts as matched, since it
/// belongs to the opening. A memo is tried at every counter `c ≥ 1` with
/// `high − L < c ≤ high + L` that it has not matched: above `high` for the sender's next
/// payments, below it for a memo included out of order.
#[derive(Clone)]
pub struct ScannerChannel {
    k_pairwise: Zeroizing<Bytes32>,
    spending: CompressedPoint,
    high: u128,
    matched: BTreeSet<u128>,
    lookahead: usize,
    /// Expected view tag → candidate counters, rebuilt when the window moves. Two hashes per
    /// counter; the address is derived only on a tag hit.
    window: BTreeMap<u8, Vec<u128>>,
}

impl ScannerChannel {
    fn new(
        k_pairwise: Zeroizing<Bytes32>,
        spending: CompressedPoint,
        high: u128,
        matched: BTreeSet<u128>,
        lookahead: usize,
    ) -> Result<Self, Error> {
        if !(1..=SCAN_LOOKAHEAD_MAX).contains(&lookahead) {
            return Err(Error::Malformed);
        }
        let mut ch = Self {
            k_pairwise,
            spending,
            high,
            matched,
            lookahead,
            window: BTreeMap::new(),
        };
        ch.rebuild();
        Ok(ch)
    }

    /// The lowest counter still inside the band below `high`.
    fn floor(&self) -> u128 {
        self.high.saturating_sub(self.lookahead as u128 - 1)
    }

    fn rebuild(&mut self) {
        let floor = self.floor();
        self.matched.retain(|&c| c >= floor);
        let top = self
            .high
            .saturating_add(self.lookahead as u128)
            .min(u128::MAX - 1);
        let mut window: BTreeMap<u8, Vec<u128>> = BTreeMap::new();
        let mut c = floor.max(FIRST_MEMO_COUNTER);
        while c <= top {
            if !self.matched.contains(&c) {
                let tag = view_tag_of(&payment_secret(&self.k_pairwise, c));
                window.entry(tag[0]).or_default().push(c);
            }
            c += 1;
        }
        self.window = window;
    }

    /// The match this memo would be on this channel, without changing anything.
    fn probe(&self, memo: &Memo) -> Option<Match> {
        for &counter in self.window.get(&memo.view_tag[0])? {
            let ss = payment_secret(&self.k_pairwise, counter);
            let Ok(address) = stealth_address_of(&self.spending, &ss) else {
                continue;
            };
            if address == memo.stealth_address {
                return Some(Match {
                    stealth_address: address,
                    shared_secret: ss,
                    counter,
                    channel_key: self.k_pairwise.clone(),
                });
            }
        }
        None
    }

    fn commit(&mut self, counter: u128) {
        self.matched.insert(counter);
        if counter > self.high {
            self.high = counter;
        }
        self.rebuild();
    }

    /// Match a memo against this channel. A hit records the counter and moves the window; a
    /// miss changes nothing.
    pub fn match_memo(&mut self, memo: &Memo) -> Option<Match> {
        let m = self.probe(memo)?;
        self.commit(m.counter);
        Some(m)
    }

    /// The highest counter matched on this channel. 0 until a memo matches.
    #[must_use]
    pub fn highest_counter(&self) -> u128 {
        self.high
    }

    /// The channel key. Secret.
    #[must_use]
    pub fn key(&self) -> &Bytes32 {
        &self.k_pairwise
    }

    /// Persisted form, role tag first:
    /// `0x02 ‖ k_pairwise(32) ‖ spending(33) ‖ high(16) ‖ lookahead(4) ‖ bitmap`, where the
    /// bitmap has `ceil(lookahead / 8)` bytes and bit `j` (byte `j / 8`, bit `j % 8`) records
    /// whether counter `high − j` is matched. Secret.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let lookahead = u32::try_from(self.lookahead).expect("bounded by new()");
        let mut bitmap = vec![0u8; self.lookahead.div_ceil(8)];
        for j in 0..self.lookahead {
            let Some(c) = self.high.checked_sub(j as u128) else {
                break;
            };
            if self.matched.contains(&c) {
                bitmap[j / 8] |= 1 << (j % 8);
            }
        }
        Zeroizing::new(
            [
                &[ROLE_SCANNER][..],
                self.k_pairwise.as_slice(),
                self.spending.as_bytes(),
                &self.high.to_be_bytes(),
                &lookahead.to_be_bytes(),
                &bitmap,
            ]
            .concat(),
        )
    }

    /// Restore from [`Self::to_bytes`]. A sender record fails at its first byte (§2.6).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on a wrong role or length, an invalid point, a lookahead outside
    /// `1..=`[`SCAN_LOOKAHEAD_MAX`] (checked before anything is allocated), or a bitmap that
    /// does not mark `high` matched or marks a counter below 0.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 86 || bytes[0] != ROLE_SCANNER {
            return Err(Error::Malformed);
        }
        let k: Bytes32 = bytes[1..33].try_into().map_err(|_| Error::Malformed)?;
        let spending = pqsa_ec::decode_point(&bytes[33..66])?;
        let high = u128::from_be_bytes(bytes[66..82].try_into().map_err(|_| Error::Malformed)?);
        let lookahead =
            u32::from_be_bytes(bytes[82..86].try_into().map_err(|_| Error::Malformed)?) as usize;
        if !(1..=SCAN_LOOKAHEAD_MAX).contains(&lookahead)
            || bytes.len() != 86 + lookahead.div_ceil(8)
        {
            return Err(Error::Malformed);
        }
        let bitmap = &bytes[86..];
        let mut matched = BTreeSet::new();
        for j in 0..bitmap.len() * 8 {
            if bitmap[j / 8] & (1 << (j % 8)) == 0 {
                continue;
            }
            match high.checked_sub(j as u128) {
                Some(c) if j < lookahead => {
                    matched.insert(c);
                }
                _ => return Err(Error::Malformed),
            }
        }
        if !matched.contains(&high) {
            return Err(Error::Malformed);
        }
        Self::new(Zeroizing::new(k), spending, high, matched, lookahead)
    }
}

/// A scanner's open channels, keyed by channel key. §2.5, §2.6.
///
/// Holds a channel only once a profile has opened it ([`Self::open`]), never holds a channel
/// key twice, and matches memos against every channel it holds.
#[derive(Clone)]
pub struct ScannerChannels {
    channels: BTreeMap<Bytes32, ScannerChannel>,
    lookahead: usize,
}

impl Default for ScannerChannels {
    fn default() -> Self {
        Self {
            channels: BTreeMap::new(),
            lookahead: SCAN_LOOKAHEAD,
        }
    }
}

impl ScannerChannels {
    /// An empty book whose channels use `lookahead` instead of [`SCAN_LOOKAHEAD`]. §2.5 lets a
    /// scanner use a larger window, and §2.6's recovery uses one.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `lookahead` is below [`SCAN_LOOKAHEAD`] or above
    /// [`SCAN_LOOKAHEAD_MAX`].
    pub fn with_lookahead(lookahead: usize) -> Result<Self, Error> {
        if !(SCAN_LOOKAHEAD..=SCAN_LOOKAHEAD_MAX).contains(&lookahead) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            channels: BTreeMap::new(),
            lookahead,
        })
    }

    /// Open a channel a profile has established (§2.1, §2.6): `h = 0`, nothing matched but
    /// counter 0, which belongs to the opening. `false`, and nothing changed, if the key is
    /// already held: a replayed opening does not reset the channel.
    ///
    /// A profile calls this only for an opening its scanner matched, never on decapsulation
    /// alone (§2.1). [`scheme3::admit`] is the schemeId 3 profile's.
    pub fn open(&mut self, k_pairwise: &Bytes32, spending: CompressedPoint) -> bool {
        if self.channels.contains_key(k_pairwise) {
            return false;
        }
        let Ok(channel) = ScannerChannel::new(
            Zeroizing::new(*k_pairwise),
            spending,
            0,
            BTreeSet::from([0]),
            self.lookahead,
        ) else {
            return false;
        };
        self.channels.insert(*k_pairwise, channel);
        true
    }

    /// Whether a channel key is held.
    #[must_use]
    pub fn holds(&self, k_pairwise: &Bytes32) -> bool {
        self.channels.contains_key(k_pairwise)
    }

    /// Match a memo against every open channel. The derived address must equal the
    /// announced one, so at most one channel and counter can match (a second would be a
    /// 160-bit collision).
    pub fn match_memo(&mut self, memo: &Memo) -> Option<Match> {
        let m = self.channels.values().find_map(|ch| ch.probe(memo))?;
        self.channels.get_mut(&*m.channel_key)?.commit(m.counter);
        Some(m)
    }

    /// Hold a persisted channel. `false`, and nothing changed, if its key is already held.
    pub fn restore(&mut self, channel: ScannerChannel) -> bool {
        if self.channels.contains_key(channel.key()) {
            return false;
        }
        self.channels.insert(*channel.key(), channel);
        true
    }

    /// Stop deriving for a channel and return it, so it can be persisted and resumed (§2.6).
    /// A retired channel MUST NOT be presented to the user as live.
    pub fn retire(&mut self, key: &Bytes32) -> Option<ScannerChannel> {
        self.channels.remove(key)
    }

    /// Every open channel, for persistence.
    pub fn iter(&self) -> impl Iterator<Item = &ScannerChannel> {
        self.channels.values()
    }

    /// How many channels are open.
    #[must_use]
    pub fn len(&self) -> usize {
        self.channels.len()
    }

    /// Whether no channel is open.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.channels.is_empty()
    }
}

// ------------------------------------------------------------------------------------------
// Recipient, §2.7
// ------------------------------------------------------------------------------------------

/// `stealth_sk = (spending_sk + H(ss)) mod n`, checked against the match's address. §2.7.
///
/// For a memo `ss` is `ss_i`. For the payment that opened a channel it is the base scheme's
/// payment secret, and the formula is the base scheme's: the schemeId 3 profile's is this one
/// (§3).
///
/// A one-time key and its `ss` together give the master spending key; do not disclose both.
///
/// # Errors
///
/// [`Error::NoValidScalar`] if the derived scalar is invalid; [`Error::MasterKeyMismatch`] if
/// the key does not control the match's address.
pub fn spend_key(master: &Master, m: &Match) -> Result<SpendKey, Error> {
    let offset = offset_of(&m.shared_secret)?;
    let stealth_sk = pqsa_ec::add_scalars(&master.spending_seed, &offset)?;
    let stealth_pk = pqsa_ec::public_point(&stealth_sk)?;
    if pqsa_ec::address_of(&stealth_pk) != m.stealth_address {
        return Err(Error::MasterKeyMismatch);
    }
    let mut key = SpendKey::default();
    key.expose_secret_mut().copy_from_slice(stealth_sk.as_ref());
    Ok(key)
}

/// `Debug` that prints secrets as `[REDACTED]`. Wire types keep derived `Debug`.
macro_rules! redacted_debug {
    ($ty:ident, secrets: [$($sf:ident),*], shown: [$($pf:ident),*]) => {
        impl core::fmt::Debug for $ty {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                let mut d = f.debug_struct(stringify!($ty));
                $( d.field(stringify!($pf), &self.$pf); )*
                $( d.field(stringify!($sf), &"[REDACTED]"); let _ = &self.$sf; )*
                d.finish()
            }
        }
    };
}

redacted_debug!(Master, secrets: [spending_seed], shown: []);
redacted_debug!(Match, secrets: [shared_secret, channel_key], shown: [stealth_address, counter]);
redacted_debug!(SenderChannel, secrets: [k_pairwise], shown: [spending, next]);
redacted_debug!(ScannerChannel, secrets: [k_pairwise, window], shown: [spending, high, matched, lookahead]);

impl core::fmt::Debug for ScannerChannels {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The map's keys are channel keys, so only the count prints.
        f.debug_struct("ScannerChannels")
            .field("open", &self.channels.len())
            .field("lookahead", &self.lookahead)
            .finish()
    }
}

pub mod scheme3;

#[cfg(test)]
mod spec_vectors;

#[cfg(test)]
mod tests;
