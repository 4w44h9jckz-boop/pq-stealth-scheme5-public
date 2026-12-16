//! schemeId 5: a pairwise stealth-address channel. A sender and a recipient who already share
//! a 32-byte channel key pay each other with one-byte memos.
//!
//! Specification: six documents, one per module. `spec/ARCHITECTURE.md` describes the split.
//!
//! | module | specified by | in `spec/ARCHITECTURE.md` | what it holds |
//! |---|---|---|---|
//! | [`pairwise`] | ERC-PPPP, `spec/ERC-PPPP-pairwise-channels.md` | the core (C) | stream secrets, the sender's counter, the scanner's window, role tags |
//! | [`sap`] | ERC-WWWW, `spec/ERC-WWWW-schemeid5.md` | the SAP usage profile, schemeId 5 | the offset and view tag (§1), the payment and reply streams (§2, §9), the registry entry (§3), memos, the sender's and scanner's channels, the spend key, the reply-key rule |
//! | [`notes`] | ERC-NNNN, `spec/ERC-NNNN-channel-notes.md` | the encrypted-note usage profile | note keys and tags (§3), sealing and opening, the note sender and scanner, the reply-key note |
//! | [`scheme3`] | ERC-KKKK, `spec/ERC-KKKK-erc8441-channel-keys.md` | a key-source profile (B) | ERC-8441's keys, combiner, payment and match, and the channel key |
//! | [`blob`] | ERC-BBBB, `spec/ERC-BBBB-erc8441-blob-delivery.md` | a delivery mechanism (D) | the ciphertext's layout in a blob, the blob form of a schemeId 3 announcement, and held announcements and their recovery |
//! | [`descriptor`] | ERC-DDDD, `spec/ERC-DDDD-channel-descriptors.md` | the registry (A) and the suites (E) | the descriptor form of the schemeId 5 entry, the descriptor's records, and what a sender reads from either form |
//!
//! A bare section number in a module is its own document's.
//!
//! A key source hands the channel a key and the recipient's spending point:
//! [`sap::SenderChannel::new`] on the sender's side, [`sap::ScannerChannels::open`] on the
//! recipient's. [`scheme3`] is the key source for ERC-8441's schemeId 3: every schemeId 3
//! payment opens a channel, and its announcement is unchanged. [`blob`] carries the same payment
//! with its ciphertext in an EIP-4844 blob, and recovers it once the blob is pruned.
//! [`descriptor`] reads the recipient's schemeId 5 entry in either form, and tells a sender which
//! streams it may start, whether it may use the blob form, and where the keys are.
//!
//! The same key carries traffic the other way. The initiator sends a reply key in a note
//! ([`notes::NoteSender::send_reply_key`]) and scans SAP's reply stream
//! ([`sap::ScannerChannels::open_reply`]); the responder takes the key from the note
//! ([`sap::ReplyKeys`]) and pays it ([`sap::SenderChannel::reply`]). Each use and direction has
//! its own label, so no two share a secret.
//!
//! | | opening | later payments | account |
//! |---|---|---|---|
//! | ERC-KKKK's schemeId 3 key source | a schemeId 3 payment, 1 602 B, unchanged | **1 B** memo, the view tag | plain EOA |
//! | the same, in ERC-BBBB's blob form | the same payment, 68 B, with `ct` in a blob | **1 B** memo, the view tag | plain EOA |
//!
//! # Role separation
//!
//! ERC-PPPP §7 requires that a scanner's channel state cannot hold a channel opened as a sender: the
//! channel key is symmetric, so a sender's own memos match its own derivation, and a shared
//! list reports the counterparty's funds as the user's own. [`sap::SenderChannel`] and
//! [`sap::ScannerChannel`] are different types with no conversion between them, as are
//! [`notes::NoteSender`] and [`notes::NoteScanner`], and the persistence path is role-tagged:
//! each `to_bytes` writes its role first ([`pairwise::ROLE_SENDER`], [`pairwise::ROLE_SCANNER`]
//! in the low nibble, the stream in the high one) and each `from_bytes` refuses the other role
//! and any other stream's record. The tag catches a wrong file being restored; it cannot stop
//! a holder of the secrets from relabelling them on purpose.
//!
//! # Example
//!
//! ```
//! use pqsa_channel::{notes, sap, scheme3};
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
//! let mut book = sap::ScannerChannels::default();
//! let base = scheme3::admit(&mut book, &scanner, &opening).expect("ours");
//! let later = book.match_memo(&memo).expect("ours");
//! assert_eq!((base.counter, later.counter), (0, 1));
//!
//! let key = sap::spend_key(&master, &later)?;
//! assert_eq!(sap::spend_key_bytes(&key).len(), 32);
//!
//! // Initiator: send a reply key in a note, and scan the reply stream it opens.
//! let reply = sap::Master { spending_seed: Zeroizing::new([0x61; 32]) };
//! let reply_pk = pqsa_ec::public_point(&reply.spending_seed)?;
//! let mut outbox = notes::NoteSender::new(Zeroizing::new(*channel.key()), notes::Direction::Forward);
//! let note = outbox.send_reply_key(&reply_pk)?;
//! let mut refunds = sap::ScannerChannels::default();
//! refunds.open_reply(channel.key(), reply_pk);
//!
//! // Recipient: match the note, then pay the reply key on the reply stream.
//! let mut inbox = notes::NoteScanners::default();
//! inbox.open(notes::Direction::Forward, &base.channel_key);
//! let mut reply_keys = sap::ReplyKeys::default();
//! reply_keys.observe(inbox.match_note(&note).and_then(|n| n.reply_key()).expect("ours"));
//! let mut back = sap::SenderChannel::reply(base.channel_key.clone(), reply_keys.usable().expect("one key"));
//! let refund = refunds.match_memo(&back.pay()?).expect("ours");
//! assert_eq!((refund.stream, refund.counter), (sap::Stream::Reply, 1));
//! sap::spend_key(&reply, &refund)?;
//! # Ok(())
//! # }
//! ```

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

pub mod blob;
pub mod descriptor;
pub mod notes;
pub mod pairwise;
pub mod sap;
pub mod scheme3;

#[cfg(test)]
mod spec_vectors;

#[cfg(test)]
mod tests;
