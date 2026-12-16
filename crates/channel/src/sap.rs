//! schemeId 5: the stealth address protocol (SAP) usage profile of the pairwise core
//! (`spec/ARCHITECTURE.md`, Section 4.1), specified by `spec/ERC-WWWW-schemeid5.md`. A bare
//! section number in this module is that document's; the core's are cited as ERC-PPPP's.
//!
//! Each counter's secret on SAP's stream is an ERC-5564 stealth payment: §1 gives its offset,
//! view tag and address, §6 its spend key, and §7 its one-byte memo. The match test is the
//! view tag, then the address, and the address decides (§5). This module also holds the
//! schemeId 5 registry entry (§3), which lists the key sources a recipient accepts memos on.
//!
//! The counters, the window and their persistence are the core's ([`crate::pairwise`]).
//! [`SenderChannel`] and [`ScannerChannel`] put them together with the channel key, the
//! recipient's spending point and this profile's match test.

use std::collections::BTreeMap;

use pqsa_core::{Bytes32, Error, VIEW_TAG_BYTES};
use pqsa_ec::CompressedPoint;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::pairwise::{
    COUNTER_BYTES, Counter, ROLE_SCANNER, ROLE_SENDER, SCAN_LOOKAHEAD, SCAN_LOOKAHEAD_MAX,
    WINDOW_HEADER_BYTES, Window, stream_secret,
};

/// The ERC-5564 `schemeId` this profile is announced under. Not reserved with the ERC-5564
/// authors.
pub const SCHEME_ID: u64 = 5;

/// Human-readable name, for vectors, test output and the deterministic seed stream. Never
/// parsed, but changing it changes the seeds [`pqsa_core::SenderState`] draws.
pub const NAME: &str = "schemeId 5 (pairwise channel)";

/// Offset domain separator. §1.
pub(crate) const DS_OFFSET: &[u8] = b"pq-stealth/offset/v1";
/// View-tag domain separator. §1.
const DS_VIEWTAG: &[u8] = b"pq-stealth/view-tag/v1";
/// The payment-secret domain separator (§2): the label of SAP's initiator-to-responder
/// stream in [`stream_secret`].
pub const DS_PAYMENT: &[u8] = b"pq-stealth/pairwise-payment/v1";

/// Bytes every channel record starts with: `role(1) ‖ k_pairwise(32) ‖ spending(33)`. The
/// core's state follows: a [`Counter`] in a [`SenderChannel`] record, a [`Window`] in a
/// [`ScannerChannel`] record.
const RECORD_PREFIX_BYTES: usize = 1 + 32 + 33;
/// Bytes of a [`SenderChannel`] record.
const SENDER_RECORD_BYTES: usize = RECORD_PREFIX_BYTES + COUNTER_BYTES;

/// One-time spending key with redacted `Debug` and cleanup on drop.
pub type SpendKey = SecretBox<Bytes32>;

/// Borrow a [`SpendKey`]'s 32 bytes for a secp256k1 ECDSA signer. Keep the owner alive.
#[must_use]
pub fn spend_key_bytes(k: &SpendKey) -> &[u8] {
    k.expose_secret()
}

/// The recipient's spending secret: the `spending_sk` of the key source whose `spending_pk`
/// the channel's addresses are derived from (§2). Never delegated.
#[derive(Clone)]
pub struct Master {
    /// Scalar every one-time key is offset from.
    pub spending_seed: Zeroizing<Bytes32>,
}

// ------------------------------------------------------------------------------------------
// §1: offset and view tag. §2: payment secret.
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

/// `ss_i = SHA256("pq-stealth/pairwise-payment/v1" ‖ k_pairwise ‖ u128be(i))`. §2.
///
/// The core's [`stream_secret`] under [`DS_PAYMENT`]. Memos use counters 1 and up. The counter
/// is derived on both sides and never published.
#[must_use]
pub fn payment_secret(k_pairwise: &Bytes32, counter: u128) -> Zeroizing<Bytes32> {
    stream_secret(DS_PAYMENT, k_pairwise, counter)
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

/// The view tag and address of the payment at `counter`. §2.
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
// Discovery, §3
// ------------------------------------------------------------------------------------------

/// The base schemes a recipient's schemeId 5 registry entry lists, if the entry is well formed:
/// one byte per `schemeId`, at least one, strictly increasing, none of them 0 or 5. §3.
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
/// schemeId 5 registry entry. §3.
#[must_use]
pub fn accepts_memos(entry: &[u8], base: u64) -> bool {
    base_schemes(entry).is_some_and(|list| list.iter().any(|&b| u64::from(b) == base))
}

/// The registry entry for ERC-6538 `registerKeys(5, entry)`, listing `bases`. §3.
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
// Wire format, §7
// ------------------------------------------------------------------------------------------

/// A payment on a channel: the view tag and the address, nothing else. §4.
///
/// No field carries the counter: both sides derive it, and a scanner finds it by trying the
/// counters of its window (ERC-PPPP §6).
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
    /// caller's to append. §7.
    #[must_use]
    pub fn to_bytes(&self) -> ([u8; 20], Vec<u8>, Vec<u8>) {
        (self.stealth_address, Vec::new(), self.view_tag.to_vec())
    }

    /// Parse ERC-5564 event fields. [`None`] for every shape §8 makes a skip: `metadata`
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
    /// [`None`]: it is not processed under this scheme's rules (§8).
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
// Sender, §4
// ------------------------------------------------------------------------------------------

/// A channel as the SENDER holds it. Cannot be scanned with. ERC-PPPP §7.
#[derive(Clone)]
pub struct SenderChannel {
    pub(crate) k_pairwise: Zeroizing<Bytes32>,
    spending: CompressedPoint,
    /// The core's counter on SAP's stream. Persist it before announcing (ERC-PPPP §5).
    counter: Counter,
}

impl SenderChannel {
    /// The sender's side of a channel a key source has just opened (ERC-PPPP §3): the channel key, the
    /// recipient's spending point, and next counter [`crate::pairwise::FIRST_COUNTER`].
    ///
    /// A key source calls this once per opening. Calling it again for the same key restarts
    /// the counter and repeats every address on the channel (§4); restore a channel with
    /// [`Self::from_bytes`] instead.
    #[must_use]
    pub fn new(k_pairwise: Zeroizing<Bytes32>, spending: CompressedPoint) -> Self {
        Self {
            k_pairwise,
            spending,
            counter: Counter::new(),
        }
    }

    /// Derive the next memo and consume its counter. §4.
    ///
    /// A counter whose offset fails §1's range check is skipped, as §4 requires, and the
    /// next one is used.
    ///
    /// # Errors
    ///
    /// [`Error::CounterExhausted`] if the counter would reach 2¹²⁸ − 1.
    pub fn pay(&mut self) -> Result<Memo, Error> {
        loop {
            let counter = self.counter.take()?;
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
        self.counter.next()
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
                &self.counter.to_bytes(),
            ]
            .concat(),
        )
    }

    /// Restore from [`Self::to_bytes`]. A scanner record fails at its first byte (ERC-PPPP §7).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on a wrong role or length, an invalid point, or `next = 0`: counter
    /// 0 is never a memo (§2).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != SENDER_RECORD_BYTES || bytes[0] != ROLE_SENDER {
            return Err(Error::Malformed);
        }
        let k: Bytes32 = bytes[1..33].try_into().map_err(|_| Error::Malformed)?;
        let spending = pqsa_ec::decode_point(&bytes[33..RECORD_PREFIX_BYTES])?;
        let counter = Counter::from_bytes(&bytes[RECORD_PREFIX_BYTES..])?;
        Ok(Self {
            k_pairwise: Zeroizing::new(k),
            spending,
            counter,
        })
    }
}

// ------------------------------------------------------------------------------------------
// Scanner, §5, and ERC-PPPP §6 and §7
// ------------------------------------------------------------------------------------------

/// A matched payment: which channel, which counter, what address, under what secret.
#[derive(Clone)]
pub struct Match {
    /// The derived stealth address, equal to the announced one: the comparison decides (§5).
    pub stealth_address: [u8; 20],
    /// The payment secret, for the one-time key: `ss_i` for a memo, and the base scheme's
    /// payment secret for the payment that opened the channel.
    pub shared_secret: Zeroizing<Bytes32>,
    /// Which payment: 0 is the base payment that opened the channel, reported by its key
    /// source; memos are 1 or more.
    pub counter: u128,
    /// The channel the payment is on. As secret as the channel: it derives every payment on it.
    pub channel_key: Zeroizing<Bytes32>,
}

/// A channel as the SCANNER holds it. Cannot be paid from. §5, ERC-PPPP §7.
///
/// The core's [`Window`] says which counters to try; this profile tries them by view tag, then
/// by address.
#[derive(Clone)]
pub struct ScannerChannel {
    k_pairwise: Zeroizing<Bytes32>,
    spending: CompressedPoint,
    window: Window,
    /// Expected view tag → candidate counters, rebuilt when the window moves. Two hashes per
    /// counter; the address is derived only on a tag hit.
    tags: BTreeMap<u8, Vec<u128>>,
}

impl ScannerChannel {
    fn new(k_pairwise: Zeroizing<Bytes32>, spending: CompressedPoint, window: Window) -> Self {
        let mut ch = Self {
            k_pairwise,
            spending,
            window,
            tags: BTreeMap::new(),
        };
        ch.reindex();
        ch
    }

    fn reindex(&mut self) {
        let mut tags: BTreeMap<u8, Vec<u128>> = BTreeMap::new();
        for c in self.window.candidates() {
            let tag = view_tag_of(&payment_secret(&self.k_pairwise, c));
            tags.entry(tag[0]).or_default().push(c);
        }
        self.tags = tags;
    }

    /// The match this memo would be on this channel, without changing anything.
    fn probe(&self, memo: &Memo) -> Option<Match> {
        for &counter in self.tags.get(&memo.view_tag[0])? {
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
        self.window.commit(counter);
        self.reindex();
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
        self.window.highest()
    }

    /// The channel key. Secret.
    #[must_use]
    pub fn key(&self) -> &Bytes32 {
        &self.k_pairwise
    }

    /// Persisted form, role tag first: `0x02 ‖ k_pairwise(32) ‖ spending(33) ‖ window`, where
    /// `window` is the core's [`Window::to_bytes`]: `high(16) ‖ lookahead(4) ‖ bitmap`. Secret.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            [
                &[ROLE_SCANNER][..],
                self.k_pairwise.as_slice(),
                self.spending.as_bytes(),
                &self.window.to_bytes(),
            ]
            .concat(),
        )
    }

    /// Restore from [`Self::to_bytes`]. A sender record fails at its first byte (ERC-PPPP §7).
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] on a wrong role or length, an invalid point, or a window record
    /// [`Window::from_bytes`] refuses: a lookahead outside `1..=`[`SCAN_LOOKAHEAD_MAX`]
    /// (checked before anything is allocated), or a bitmap that does not mark `high` matched or
    /// marks a counter below 0.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < RECORD_PREFIX_BYTES + WINDOW_HEADER_BYTES || bytes[0] != ROLE_SCANNER {
            return Err(Error::Malformed);
        }
        let k: Bytes32 = bytes[1..33].try_into().map_err(|_| Error::Malformed)?;
        let spending = pqsa_ec::decode_point(&bytes[33..RECORD_PREFIX_BYTES])?;
        let window = Window::from_bytes(&bytes[RECORD_PREFIX_BYTES..])?;
        Ok(Self::new(Zeroizing::new(k), spending, window))
    }
}

/// A scanner's open channels, keyed by channel key. §5, ERC-PPPP §7.
///
/// Holds a channel only once a key source has opened it ([`Self::open`]), never holds a channel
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
    /// An empty book whose channels use `lookahead` instead of [`SCAN_LOOKAHEAD`]. ERC-PPPP §6
    /// lets a scanner use a larger window, and ERC-PPPP §7's recovery uses one.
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

    /// Open a channel a key source has established (ERC-PPPP §3 and §7): `h = 0`, nothing matched but
    /// counter 0, which belongs to the opening. `false`, and nothing changed, if the key is
    /// already held: a replayed opening does not reset the channel.
    ///
    /// A key source calls this only for an opening its scanner matched, never on
    /// decapsulation alone (ERC-PPPP §3). [`crate::scheme3::admit`] is the schemeId 3 profile's.
    pub fn open(&mut self, k_pairwise: &Bytes32, spending: CompressedPoint) -> bool {
        if self.channels.contains_key(k_pairwise) {
            return false;
        }
        let Ok(window) = Window::opened(self.lookahead) else {
            return false;
        };
        self.channels.insert(
            *k_pairwise,
            ScannerChannel::new(Zeroizing::new(*k_pairwise), spending, window),
        );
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

    /// Stop deriving for a channel and return it, so it can be persisted and resumed (ERC-PPPP §7).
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
// Recipient, §6
// ------------------------------------------------------------------------------------------

/// `stealth_sk = (spending_sk + H(ss)) mod n`, checked against the match's address. §6.
///
/// For a memo `ss` is `ss_i`. For the payment that opened a channel it is the base scheme's
/// payment secret, and the formula is the base scheme's: the schemeId 3 profile's is this one
/// (ERC-KKKK).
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

redacted_debug!(Master, secrets: [spending_seed], shown: []);
redacted_debug!(Match, secrets: [shared_secret, channel_key], shown: [stealth_address, counter]);
redacted_debug!(SenderChannel, secrets: [k_pairwise], shown: [spending, counter]);
redacted_debug!(ScannerChannel, secrets: [k_pairwise, tags], shown: [spending, window]);

impl core::fmt::Debug for ScannerChannels {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The map's keys are channel keys, so only the count prints.
        f.debug_struct("ScannerChannels")
            .field("open", &self.channels.len())
            .field("lookahead", &self.lookahead)
            .finish()
    }
}
