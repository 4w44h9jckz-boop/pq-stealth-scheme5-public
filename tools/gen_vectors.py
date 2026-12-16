"""Emit the tier-2 conformance vectors. **Imports nothing from the implementation.**

    gen_vectors.py [--out vectors] [root]

Exit 0 if every row in every supported plan section is emitted, 1 on a coverage or content
failure, and 2 on a usage error.

WHY THIS FILE EXISTS AND WHAT IT MUST NOT DO. This generator comes ahead of any
cryptography, deliberately, for one reason: a fixture derived from the
code it validates tests self-consistency and nothing else. So it imports `tools/vecprim.py`
-- arithmetic written from the standards -- and the vendored NIST ACVP file, and nothing from
`crates/`.

**The row list is read off `vectors/PLAN.md`.** It is not written here. A generator with its own
list of ids can emit a set that disagrees with the plan and report success, and the plan is what
the author reads.

THE ML-KEM SUBSTITUTION, AND WHAT IT COSTS. The plan assumed the generator would use "one
ML-KEM library". None is installed and writing one is a project rather than a task -- 600-plus
lines of NTT and sampling, and a second unreviewed KEM in the tree. So this consumes NIST ACVP
`(d, z) -> ek` and `(ek, m) -> (c, k)` tuples instead, which is what the tier split already says.

ACVP's keyGen and encapsulation cases use different keys, so the surviving vectors use only
combinations directly supported by published tuples. The generator fails if the plan names a
row it cannot build; it never emits placeholders.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gcmsiv  # noqa: E402
import vecprim as vp  # noqa: E402

PLAN = Path("vectors/PLAN.md")
TIER1 = Path("vectors/tier1/ml-kem-1024-acvp.json")
TIER1_AEAD = Path("vectors/tier1/aes-256-gcm-siv-rfc8452.json")

# ML-KEM-1024's lengths, from FIPS 203 with k = 4, du = 11, dv = 5: ek = 384k + 32 and
# ct = 32(du*k + dv). The expanded dk is dk_pke(384k) || ek || H(ek)(32) || z(32), which is
# where V5-14 and V5-15 read ek from. `tools/derive_sizes.py` checks the same formulas.
MLKEM_K = 4
EK_BYTES = 384 * MLKEM_K + 32
CT_BYTES = 32 * (11 * MLKEM_K + 5)
DK_PKE_BYTES = 384 * MLKEM_K
EK_IN_DK = slice(DK_PKE_BYTES, DK_PKE_BYTES + EK_BYTES)
H_EK_IN_DK = slice(DK_PKE_BYTES + EK_BYTES, DK_PKE_BYTES + EK_BYTES + 32)
EK_SOURCE = (f"dk[{EK_IN_DK.start}:{EK_IN_DK.stop}] per FIPS 203's expanded key layout, "
             f"checked against the H(ek) at dk[{H_EK_IN_DK.start}:{H_EK_IN_DK.stop}]")

# The plan groups this generator builds, in emission order. Every invocation builds all of
# them: there is no partial run, which is what lets the manifest be REPLACED rather than
# merged below. `main` compares this set with the plan directly.
#
# One group per file, and each file belongs to one document: Section1 and Section2 to ERC-WWWW
# (schemeId 5 payments), Section3 to ERC-PPPP (the channel), Section4 to ERC-KKKK (the
# schemeId 3 key source), Section5 to ERC-NNNN (encrypted notes), Section6 to ERC-BBBB (blob
# delivery) and Section7 to ERC-DDDD (channel descriptors). The V5 ids are shared across
# Sections 2 to 4, so an id names one row whichever file it ships in; the notes' ids start VN,
# the blob rows' VB and the descriptor rows' VD.
GROUPS = ("1", "2", "3", "4", "5", "6", "7")

GROUP = re.compile(r"^## (?:\d+[a-z]?)\.\s*Section([\d.]+)")
ROW = re.compile(r"^\|\s*(V[0-9A-Z]+-\d+[a-z]?)\s*\|")

# THE WITHDRAWN-ROW RULE: a row whose CLAIM cell is struck through or says "no vector --
# deliberately" is not a fixture. A reader should still see it, and a generator must neither
# emit it (that resurrects a requirement that no longer exists) nor report it missing (that
# demands a fixture for one). The self-test exercises both patterns.
#
# WITHDRAWN_CELL is case-sensitive and claim-cell-scoped on purpose: a live row's failure
# column may legitimately say "the withdrawn rule", and matching case-insensitively anywhere
# in the row read such a vector as withdrawn.
EMPTY_CELL = re.compile(r"no vector\s*[-—–]{1,2}\s*deliberately", re.I)
WITHDRAWN_CELL = re.compile(r"WITHDRAWN|~~")

# Inline code spans are blanked before the split, so a pipe inside backticks cannot shift
# every cell to its right -- the plan escapes literal pipes as `\|` inside code spans, and a
# raw split reads each one as a cell boundary.
CODE_SPAN = re.compile(r"`[^`]*`")


def claim_cell(line: str) -> str:
    """The second cell of a vector row, or "" if the row is malformed."""
    cells = CODE_SPAN.sub("", line).split("|")
    return cells[2].strip() if len(cells) > 2 else ""

# Read off ERC-WWWW Section 2 and ERC-KKKK Section 4 rather than remembered: a remembered
# separator that appears nowhere in the specification would derive every V5 row under the
# wrong constant.
DS_CHANNEL = b"pq-stealth/pairwise/v1"
DS_PAYMENT = b"pq-stealth/pairwise-payment/v1"
DS_PAYMENT_REPLY = b"pq-stealth/pairwise-payment-reply/v1"
DS_NOTE = b"pq-stealth/pairwise-note/v1"
DS_NOTE_REPLY = b"pq-stealth/pairwise-note-reply/v1"
DS_NOTE_KEY = b"pq-stealth/note-key/v1"
DS_NOTE_TAG = b"pq-stealth/note-tag/v1"
NOTE_TAG_BYTES = 8
NOTE_MIN_BYTES = NOTE_TAG_BYTES + 1 + gcmsiv.TAG_BYTES
# ERC-BBBB Section 3: an EIP-4844 blob, and a ciphertext 31 bytes per field element.
FIELD_ELEMENTS_PER_BLOB = 4096
BYTES_PER_FIELD_ELEMENT = 32
BYTES_PER_BLOB = FIELD_ELEMENTS_PER_BLOB * BYTES_PER_FIELD_ELEMENT
PAYLOAD_BYTES_PER_FIELD_ELEMENT = 31
BLS_MODULUS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
VERSIONED_HASH_VERSION_KZG = 0x01
BLOB_FORM_BYTES = 33 + 32 + 2
# ERC-DDDD Sections 2 to 5, read off the prose.
ENTRY_MARKER = 0x00
ENTRY_VERSION = 0x01
ENTRY_HEADER_BYTES = 2 + 32
MAX_URI_BYTES = 256
DESCRIPTOR_FORMAT = 0x01
MAX_DESCRIPTOR_BYTES = 16384
RECORD_SUITE, RECORD_KEYS, RECORD_DELIVERY = 0x01, 0x02, 0x03
FIRST_SKIPPABLE = 0x80
PROFILE_SAP, PROFILE_NOTES = 0x0005, 0x0100
MECHANISM_BLOB = 0x0001
META_ADDRESS_BYTES = 66 + EK_BYTES
COUNTER_BYTES = 16
# ERC-8441's schemeId 3 separator: the opening's payment secret (ERC-KKKK Section 4), V5-13 to
# V5-16.
DS_HYBRID_ERC8441 = b"pq-stealth/hybrid-payment/v1"
# WHY A ROW IS `provisional`, in one place because it was in three and they drifted.
#
# The distinction that is easy to lose: "agreed" means two INDEPENDENT implementations
# converging in the wild — which is also how an unstated parameter masquerades as a
# chosen constant. What exists for these rows is this project's implementation plus
# a blinded re-derivation from this project's prose. Both are inside the project, so the
# constant is still a proposal -- and saying "no implementation has agreed" would send a
# reader looking for agreement that exists inside this project.
# The recipient of V5-14, V5-15 and V5-16, whose KEM key is an ACVP decapsulation case's. ACVP
# gives that key only expanded, with no (d, z) behind it, so it cannot be an ERC-KKKK Section 3
# tracking key; the rows give ss_pq so that an implementation holding seeds can start there.
# Names NIST's file, not a local copy, so a row read on its own says where `dk` is.
ACVP_DK = "the expanded dk of NIST ACVP ML-KEM-encapDecap-FIPS203, decapsulation tcId {tc}"
RECIPIENT_EXPANDED = ("V5-10's viewing key with the KEM key of ACVP decapsulation tcId {tc}. "
                      "ACVP gives that key only in expanded form, so an implementation that "
                      "holds keys as (d, z) seeds starts from the ss_pq given here")
PROVISIONAL_WHY = ("NO OUTSIDE implementation has adopted it. This document's own implementation produces these bytes and an independent blinded re-derivation from the prose alone agreed on them, and neither is an outside party -- the constant is still a proposal")
def plan_rows(root: Path) -> dict[str, list[tuple[str, str]]]:
    """{group: [(row id, claim cell), ...]} read off the plan, in document order.

    The claim cell rides along so the caller can classify the row: a struck-through claim
    (WITHDRAWN, SUPERSEDED) or a "no vector -- deliberately" reservation is a row a reader
    should still see and a generator must neither emit nor report missing. Wave 1 never had
    one in its groups, which is why this function returned bare ids for as long as it did.
    """
    out: dict[str, list[tuple[str, str]]] = {}
    cur: str | None = None
    for ln in (root / PLAN).read_text(encoding="utf-8").split("\n"):
        m = GROUP.match(ln)
        if m:
            cur = m.group(1)
            out.setdefault(cur, [])
            continue
        m = ROW.match(ln)
        if m and cur:
            out[cur].append((m.group(1), claim_cell(ln)))
    return out


def repeated_ids(rows: dict[str, list[tuple[str, str]]]) -> list[str]:
    """Ids that appear more than once in the same plan section."""
    out: list[str] = []
    for group, items in rows.items():
        counts: dict[str, int] = {}
        for rid, _cell in items:
            counts[rid] = counts.get(rid, 0) + 1
        for rid, n in sorted(counts.items()):
            if n > 1:
                out.append(f"Section{group} {rid} ({n} times)")
    return out


def ids_in_several_sections(rows: dict[str, list[tuple[str, str]]]) -> list[str]:
    """Ids that the plan lists in more than one section.

    The V5 ids are shared by three files, so one id in two of them would ship two rows under
    one name, and a reader citing it could be reading either.
    """
    where: dict[str, list[str]] = {}
    for group, items in rows.items():
        for rid in dict.fromkeys(rid for rid, _cell in items):
            where.setdefault(rid, []).append(f"Section{group}")
    return [f"{rid} ({', '.join(groups)})" for rid, groups in sorted(where.items())
            if len(groups) > 1]


def not_a_fixture(cell: str) -> bool:
    """Whether a plan row's claim cell marks it withdrawn or reserved."""
    return bool(EMPTY_CELL.search(cell) or WITHDRAWN_CELL.search(cell))


def tier1(root: Path) -> dict:
    return json.loads((root / TIER1).read_text(encoding="utf-8"))


def aead_selftest(aead: dict) -> tuple[int, list[str]]:
    """tools/gcmsiv.py against every vendored RFC 8452 vector: the two derived keys, Seal, Open,
    and Open refusing the result with its last byte flipped. (checks run, disagreements)."""
    bad: list[str] = []
    cases = aead.get("aes_256_gcm_siv", [])
    for i, c in enumerate(cases):
        key, nonce, aad, pt = (bytes.fromhex(c[f]) for f in ("key", "nonce", "aad", "plaintext"))
        result = bytes.fromhex(c["result"])
        where = f"RFC 8452 {c['section']} case {i}"
        if gcmsiv.derive_keys(key, nonce) != (bytes.fromhex(c["auth_key"]),
                                               bytes.fromhex(c["enc_key"])):
            bad.append(f"{where}: derived keys")
        if gcmsiv.seal(key, nonce, pt, aad) != result:
            bad.append(f"{where}: Seal")
        if gcmsiv.open_(key, nonce, result, aad) != pt:
            bad.append(f"{where}: Open")
        if gcmsiv.open_(key, nonce, result[:-1] + bytes([result[-1] ^ 1]), aad) is not None:
            bad.append(f"{where}: Open accepted an altered tag")
    return 4 * len(cases), bad


def hx(b: bytes) -> str:
    return b.hex()


def resized(b: bytes, n: int) -> bytes:
    """`b` cut to `n` bytes, or padded to them with 0x11: how V5-05 makes its malformed fields."""
    return b[:n] + b"\x11" * (n - len(b))


# --------------------------------------------------------------------------------------
# Section1 -- common to every schemeId. No KEM, no curve beyond the group order.
# --------------------------------------------------------------------------------------

def group_1() -> dict[str, dict]:
    v: dict[str, dict] = {}
    ss = bytes(range(32))
    base, scalar = vp.h_of_ss(ss)
    v["V1-01"] = {
        "claim": "H(ss) = SHA256(DS_offset || ss), range-checked",
        "given": {"ss": hx(ss)},
        "expect": {"base": hx(base), "offset": f"{scalar:064x}"},
    }

    # V1-02 pins BIG-ENDIAN. The `wrong` column is the whole point: a little-endian read gives
    # a different scalar, a different address, and funds nobody can spend. So the vector states
    # the wrong answer too, computed the wrong way on purpose.
    be = vp.offset_scalar(base)
    le = int.from_bytes(base, "little") % vp.N
    v["V1-02"] = {
        "claim": "every digest is big-endian",
        "given": {"ss": hx(ss), "base": hx(base)},
        "expect": {"offset_big_endian": f"{be:064x}"},
        "wrong": {"offset_little_endian": f"{le:064x}",
                  "note": "a different scalar, therefore a different address, therefore funds "
                          "the recipient cannot spend. Silent and total"},
    }

    # V1-03 and V1-04 are the two ways out of range. Neither is reachable from a findable `ss`,
    # so `base` is supplied directly; the outcome is a failure, after which the sender draws
    # new randomness.
    zero = bytes(32)
    v["V1-03"] = {
        "claim": "the range check MUST reject base = 0",
        "given": {"base": hx(zero)},
        "expect": {"outcome": "fail"},
        "wrong": {"offset": f"{0:064x}",
                  "note": "no range check: offset 0 makes the stealth address the address of "
                          "spending_pk itself, which links the payment to the registered key"},
    }

    nb = vp.N.to_bytes(32, "big")
    v["V1-04"] = {
        "claim": "the range check MUST reject base = n",
        "given": {"base": hx(nb)},
        "expect": {"outcome": "fail"},
        "wrong": {"offset_reduced_mod_n": f"{vp.N % vp.N:064x}",
                  "note": "reducing mod n instead of failing, which some libraries do silently "
                          "and which gives offset 0"},
    }

    n1 = (vp.N - 1).to_bytes(32, "big")
    v["V1-05"] = {
        "claim": "base = n - 1 is valid",
        "given": {"base": hx(n1)},
        "expect": {"offset": f"{vp.offset_scalar(n1):064x}"},
        "wrong": {"note": "rejected -- an off-by-one in the bound loses a legitimate payment"},
    }

    tag = vp.view_tag(ss)
    v["V1-07"] = {
        "claim": "view_tag = SHA256(DS_viewtag || ss)[0]",
        "given": {"ss": hx(ss)},
        "expect": {"view_tag": hx(tag), "view_tag_bytes": vp.VIEW_TAG_BYTES},
        "wrong": {
            "superseded_eight_byte_width":
                hx(hashlib.sha256(vp.DS_VIEWTAG + ss).digest()[:8]),
            "trailing_byte_of_own_digest":
                hx(hashlib.sha256(vp.DS_VIEWTAG + ss).digest()[31:]),
            "leading_byte_of_H_ss": hx(base[:1]),
            "note": "an eight-byte tag is what a design that matches on the tag alone "
                    "needs; here the announced stealthAddress decides (Section 5) and the "
                    "tag is a one-byte prefilter, as ERC-5564 lays it out. An implementation "
                    "carrying the wider tag matches nothing",
        },
    }
    return v
def u128be(i: int) -> bytes:
    return i.to_bytes(COUNTER_BYTES, "big")


def channel_key(ss_ec: bytes, ss_pq: bytes, epk: bytes, ct: bytes, vpk: bytes, ek: bytes,
                ds: bytes = DS_CHANNEL) -> bytes:
    """ERC-KKKK Section 4's combiner, under the channel separator unless told otherwise."""
    return hashlib.sha3_256(ds + ss_ec + ss_pq + epk + ct + vpk + ek).digest()


def payment_secret(k: bytes, counter: int) -> bytes:
    """ERC-WWWW Section 2: SHA256(DS_payment || k_pairwise || u128be(counter))."""
    return hashlib.sha256(DS_PAYMENT + k + u128be(counter)).digest()


def stream_secret(label: bytes, k: bytes, counter: int) -> bytes:
    """ERC-PPPP Section 4: s(L, i) = SHA256(L || k || u128be(i))."""
    return hashlib.sha256(label + k + u128be(counter)).digest()


def payment(k: bytes, counter: int, spending_pt,
            label: bytes = DS_PAYMENT) -> tuple[bytes, bytes, bytes]:
    """(ss_i, view_tag, address) of the payment at `counter` on the stream `label`."""
    ss_i = stream_secret(label, k, counter)
    stealth = vp.add(spending_pt, vp.mul(vp.h_of_ss(ss_i)[1]))
    return ss_i, vp.view_tag(ss_i), vp.address_of(stealth)


def window_outcomes(k: bytes, spending_pt, lookahead: int, counters: list[int],
                    lies: frozenset[int] = frozenset()) -> list[str]:
    """ERC-PPPP Section 6's window, run over memos at `counters`, written from the prose.

    A scanner keeps the highest matched counter h (0 when the channel opens) and the counters
    it has matched in (h - L, h]. A memo matches at counter c >= 1 if h - L < c <= h + L, c is
    not matched, the view tag of ss_c equals metadata[0] and the address of ss_c equals
    stealthAddress.
    """
    high, matched = 0, {0}
    out = []
    for idx, c in enumerate(counters):
        _, tag, addr = payment(k, c, spending_pt)
        announced = addr if idx not in lies else bytes(20)
        hit = None
        for cand in range(max(1, high - lookahead + 1), high + lookahead + 1):
            if cand in matched:
                continue
            _, t2, a2 = payment(k, cand, spending_pt)
            if t2 == tag and a2 == announced:
                hit = cand
                break
        if hit is None:
            out.append("skip")
            continue
        matched.add(hit)
        high = max(high, hit)
        matched = {m for m in matched if m > high - lookahead}
        out.append(f"match at counter {hit}")
    return out


def address_of_ss(spending_pt, ss: bytes) -> bytes:
    """ERC-WWWW Section 1: the address of spending_pk + H(ss)*G."""
    return vp.address_of(vp.add(spending_pt, vp.mul(vp.h_of_ss(ss)[1])))


def erc8441_payment(ss_ec: bytes, ss_pq: bytes, epk: bytes, ct: bytes, vpk: bytes, ek: bytes,
                    spending_pt) -> tuple[bytes, bytes, bytes]:
    """ERC-KKKK Section 4: (ss_3, view_tag, address) of ERC-8441's payment from these inputs."""
    ss3 = channel_key(ss_ec, ss_pq, epk, ct, vpk, ek, DS_HYBRID_ERC8441)
    return ss3, vp.view_tag(ss3), address_of_ss(spending_pt, ss3)


def memo_outcomes(k: bytes, label: bytes, payee_pt, lookahead: int,
                  memos: list[tuple[bytes, bytes]]) -> list[str]:
    """ERC-PPPP Section 6's window on the stream `label`, over (view tag, address) memos.

    The same rule as `window_outcomes`, for memos given as bytes rather than as counters, so a
    memo from another stream, or paying another key, can be offered to the window.
    """
    high, matched = 0, {0}
    out = []
    for tag, announced in memos:
        hit = None
        for cand in range(max(1, high - lookahead + 1), high + lookahead + 1):
            if cand in matched:
                continue
            _, t2, a2 = payment(k, cand, payee_pt, label)
            if t2 == tag and a2 == announced:
                hit = cand
                break
        if hit is None:
            out.append("skip")
            continue
        matched.add(hit)
        high = max(high, hit)
        matched = {m for m in matched if m > high - lookahead}
        out.append(f"match at counter {hit}")
    return out


def reply_key_decision(keys: list[bytes]) -> bytes | None:
    """ERC-WWWW Section 9, items 3 and 4, from the prose: the key reply memos may pay after
    reply-key notes carrying `keys`, in order, or None."""
    if not keys or any(key != keys[0] for key in keys):
        return None
    return keys[0]


def note_key(s: bytes) -> bytes:
    """ERC-NNNN Section 3."""
    return hashlib.sha256(DS_NOTE_KEY + s).digest()


def note_tag(s: bytes) -> bytes:
    """ERC-NNNN Section 3."""
    return hashlib.sha256(DS_NOTE_TAG + s).digest()[:NOTE_TAG_BYTES]


def note(label: bytes, k: bytes, counter: int, kind: int, body: bytes) -> bytes:
    """ERC-NNNN Section 4: note_tag || Seal(note_key, 0^12, type || body, "")."""
    s = stream_secret(label, k, counter)
    return note_tag(s) + gcmsiv.seal(note_key(s), bytes(12), bytes([kind]) + body)


def is_point(b: bytes) -> bool:
    try:
        vp.decode_compressed(b)
    except ValueError:
        return False
    return True


def field_elements_per_ct() -> int:
    """ERC-BBBB Section 3: ceil(1568 / 31) = 51."""
    return -(-CT_BYTES // PAYLOAD_BYTES_PER_FIELD_ELEMENT)


def max_index() -> int:
    """ERC-BBBB Section 3: the last field element a ciphertext can start at."""
    return FIELD_ELEMENTS_PER_BLOB - field_elements_per_ct()


def place(blob: bytearray, index: int, ct: bytes) -> None:
    """ERC-BBBB Section 3, the sender: ct from field element `index`, 31 bytes into bytes 1 to
    31 of each, byte 0 zero, and the bytes after ct zero."""
    assert len(blob) == BYTES_PER_BLOB and len(ct) == CT_BYTES and 0 <= index <= max_index()
    for j in range(field_elements_per_ct()):
        chunk = ct[PAYLOAD_BYTES_PER_FIELD_ELEMENT * j:PAYLOAD_BYTES_PER_FIELD_ELEMENT * (j + 1)]
        fe = b"\x00" + chunk.ljust(PAYLOAD_BYTES_PER_FIELD_ELEMENT, b"\x00")
        at = BYTES_PER_FIELD_ELEMENT * (index + j)
        blob[at:at + BYTES_PER_FIELD_ELEMENT] = fe


def ct_at(blob: bytes, index: int) -> bytes:
    """ERC-BBBB Section 3, the scanner: bytes 1 to 31 of field elements index .. index + 50,
    concatenated, cut to 1568 bytes. Byte 0 and the bytes after ct are ignored."""
    assert len(blob) == BYTES_PER_BLOB and 0 <= index <= max_index()
    payload = b"".join(blob[BYTES_PER_FIELD_ELEMENT * (index + j) + 1:
                            BYTES_PER_FIELD_ELEMENT * (index + j + 1)]
                       for j in range(field_elements_per_ct()))
    return payload[:CT_BYTES]


def blob_form_of(scheme_id: int, ephemeral_pub_key: bytes, metadata: bytes) -> dict:
    """ERC-BBBB Sections 4 and 9, from the prose: which form a schemeId 3 announcement is.

    The calldata form is ERC-8441's 1601-byte epk || ct. The blob form is 67 bytes,
    epk || versioned_hash || u16be(index), with a valid compressed epk, a version byte of 0x01
    and an index of at most 4045. Each needs metadata[0]. Anything else, and anything under
    another schemeId, is a skip."""
    if scheme_id != 3 or len(metadata) < 1:
        return {"form": "skip"}
    e = ephemeral_pub_key
    if len(e) == 33 + CT_BYTES and is_point(e[:33]):
        return {"form": "calldata form"}
    if len(e) == BLOB_FORM_BYTES and is_point(e[:33]) and e[33] == VERSIONED_HASH_VERSION_KZG:
        index = int.from_bytes(e[65:67], "big")
        if index <= max_index():
            return {"form": "blob form", "index": index}
    return {"form": "skip"}


def note_outcomes(k: bytes, label: bytes, lookahead: int, notes: list[bytes]) -> list[dict]:
    """ERC-NNNN Section 5 with ERC-PPPP Section 6's window, from the prose.

    A note matches at an unmatched counter c >= 1 with h - L < c <= h + L if it is at least 25
    bytes, its first 8 bytes are note_tag(s(L, c)) and Open succeeds. A failed Open records
    nothing. Types other than 0x01 and 0x02 are matched and not acted on, and a reply key
    counts only on the forward stream and only as a valid compressed point.
    """
    high, matched = 0, {0}
    out = []
    for n in notes:
        hit = None
        if len(n) >= NOTE_MIN_BYTES:
            for cand in range(max(1, high - lookahead + 1), high + lookahead + 1):
                if cand in matched:
                    continue
                s = stream_secret(label, k, cand)
                if note_tag(s) != n[:NOTE_TAG_BYTES]:
                    continue
                plaintext = gcmsiv.open_(note_key(s), bytes(12), n[NOTE_TAG_BYTES:])
                if plaintext is None:
                    continue
                hit = (cand, plaintext)
                break
        if hit is None:
            out.append({"outcome": "skip"})
            continue
        cand, plaintext = hit
        matched.add(cand)
        high = max(high, cand)
        matched = {m for m in matched if m > high - lookahead}
        kind, body = plaintext[0], plaintext[1:]
        reply_key = (hx(body) if kind == 0x02 and label == DS_NOTE and is_point(body)
                     else None)
        out.append({"outcome": f"match at counter {cand}", "type": f"{kind:02x}",
                    "body": hx(body), "type_known": kind in (0x01, 0x02),
                    "reply_key": reply_key})
    return out


def record(kind: int, value: bytes) -> bytes:
    """ERC-DDDD Section 3: type || u16be(len(value)) || value."""
    return bytes([kind]) + len(value).to_bytes(2, "big") + value


def suite(source: int, profile: int) -> bytes:
    return record(RECORD_SUITE, source.to_bytes(2, "big") + profile.to_bytes(2, "big"))


def keys_record(source: int, keys: bytes) -> bytes:
    return record(RECORD_KEYS, source.to_bytes(2, "big") + keys)


def delivery(source: int, mechanism: int) -> bytes:
    return record(RECORD_DELIVERY, source.to_bytes(2, "big") + mechanism.to_bytes(2, "big"))


def descriptor(records: list[bytes]) -> bytes:
    """ERC-DDDD Section 3: the format byte, then the records in increasing byte order."""
    return bytes([DESCRIPTOR_FORMAT]) + b"".join(sorted(records))


def read_descriptor(b: bytes) -> tuple[str, list[tuple[int, bytes]]]:
    """ERC-DDDD Sections 3 and 4, from the prose: ("ok", records), or ("malformed", []) or
    ("unsupported", []). Each case in the vectors breaks one rule, so the order the checks
    run in decides nothing."""
    if not b:
        return "malformed", []
    if b[0] != DESCRIPTOR_FORMAT:
        return "unsupported", []
    if len(b) > MAX_DESCRIPTOR_BYTES:
        return "malformed", []
    out: list[tuple[int, bytes]] = []
    previous = b""
    sources_with_keys = set()
    at = 1
    while at < len(b):
        if at + 3 > len(b):
            return "malformed", []
        kind, n = b[at], int.from_bytes(b[at + 1:at + 3], "big")
        if at + 3 + n > len(b):
            return "malformed", []
        encoded, value = b[at:at + 3 + n], b[at + 3:at + 3 + n]
        if encoded <= previous:
            return "malformed", []
        previous = encoded
        at += 3 + n
        source = int.from_bytes(value[:2], "big") if len(value) >= 2 else None
        if kind in (RECORD_SUITE, RECORD_DELIVERY):
            if len(value) != 4 or source in (0, 5) or int.from_bytes(value[2:], "big") == 0:
                return "malformed", []
        elif kind == RECORD_KEYS:
            if len(value) < 3 or source in (0, 5) or source in sources_with_keys:
                return "malformed", []
            k = value[2:]
            if source == 3 and not (len(k) == META_ADDRESS_BYTES and is_point(k[:33])
                                    and is_point(k[33:66])):
                return "malformed", []
            sources_with_keys.add(source)
        elif kind < FIRST_SKIPPABLE:
            return "unsupported", []
        out.append((kind, value))
    return "ok", out


def read_entry(e: bytes) -> dict:
    """ERC-DDDD Section 2 with ERC-WWWW Section 3, from the prose: which form a schemeId 5
    entry is."""
    if not e:
        return {"form": "malformed"}
    if e[0] != ENTRY_MARKER:
        return ({"form": "list", "bases": list(e)} if entry_decision(e, 3)[0]
                else {"form": "malformed"})
    if len(e) < 2:
        return {"form": "malformed"}
    if e[1] != ENTRY_VERSION:
        return {"form": "unsupported"}
    uri = e[ENTRY_HEADER_BYTES:]
    if (len(e) < ENTRY_HEADER_BYTES or len(uri) > MAX_URI_BYTES
            or any(not 0x21 <= c <= 0x7e for c in uri)):
        return {"form": "malformed"}
    return {"form": "descriptor", "commitment": hx(e[2:ENTRY_HEADER_BYTES]),
            "uri": uri.decode("ascii")}


def descriptor_entry(d: bytes, uri: str = "") -> bytes:
    return bytes([ENTRY_MARKER, ENTRY_VERSION]) + hashlib.sha256(d).digest() + uri.encode()


def sender_reads(entry: bytes, copies: list[bytes]) -> dict:
    """ERC-DDDD Section 6, from the prose: what a sender may do for channels of key source 3.
    A list-form entry reads as SUITE(b, 5) for each base b; a descriptor-form entry as the
    first copy whose SHA-256 is its commitment. Anything else reads as no entry: no memo, no
    note, the calldata form, and the keys from the schemeId 3 registration."""
    nothing = {"memos": False, "notes": False, "blob_form": False,
               "keys_from": "the schemeId 3 registration"}
    form = read_entry(entry)
    if form["form"] == "list":
        records = [(RECORD_SUITE, b.to_bytes(2, "big") + PROFILE_SAP.to_bytes(2, "big"))
                   for b in form["bases"]]
        outcome = "list form"
    elif form["form"] == "descriptor":
        committed = [c for c in copies if hx(hashlib.sha256(c).digest()) == form["commitment"]]
        if not committed:
            return {"outcome": "not committed: as if no entry", **nothing}
        verdict, records = read_descriptor(committed[0])
        if verdict != "ok":
            return {"outcome": f"{verdict}: as if no entry", **nothing}
        outcome = "descriptor form"
    else:
        return {"outcome": f"{form['form']}: as if no entry", **nothing}
    has = set(records)

    def pair(kind: int, a: int, b: int) -> tuple[int, bytes]:
        return kind, a.to_bytes(2, "big") + b.to_bytes(2, "big")

    keys = [v[2:] for kind, v in records if kind == RECORD_KEYS and v[:2] == b"\x00\x03"]
    return {"outcome": outcome,
            "memos": pair(RECORD_SUITE, 3, PROFILE_SAP) in has,
            "notes": pair(RECORD_SUITE, 3, PROFILE_NOTES) in has,
            "blob_form": pair(RECORD_DELIVERY, 3, MECHANISM_BLOB) in has,
            "keys_from": "the descriptor" if keys else "the schemeId 3 registration"}


def entry_decision(entry: bytes, base: int) -> tuple[bool, bool]:
    """ERC-WWWW Section 3, from the prose: (well formed, memos on a channel opened under `base`)."""
    well_formed = (len(entry) > 0
                   and all(a < b for a, b in zip(entry, entry[1:]))
                   and not any(b in (0, 5) for b in entry))
    return well_formed, well_formed and base in entry


def channel_rows(t1: dict) -> dict[str, dict]:
    """Every row of Sections 2 to 7: each starts from V5-12's key, V5-14's opening or
    V5-10's meta-address."""
    v: dict[str, dict] = {}
    en = t1["encapsulation"][0]
    ek = bytes.fromhex(en["ek"])
    ct = bytes.fromhex(en["c"])
    ss_pq = bytes.fromhex(en["k"])

    esk = int.from_bytes(bytes([0x22]) * 32, "big")
    epk_pt = vp.mul(esk)
    epk = vp.encode_compressed(epk_pt)
    v_seed = int.from_bytes(bytes([0x53]) * 32, "big")
    viewing_pk_ec = vp.encode_compressed(vp.mul(v_seed))

    # ss_ec is the x-coordinate ALONE. V5-12 names the 33-byte compressed form as a wrong
    # answer.
    shared_pt = vp.mul(esk, vp.decode_compressed(viewing_pk_ec))
    ss_ec = shared_pt[0].to_bytes(32, "big")

    # V5-10's recipient, built first so every row can state its inputs in full: spending 0x51..,
    # viewing 0x53.., and the (d, z) of the second ACVP keyGen case, so its ek is NIST's.
    # ERC-8441's own vectors use spending 0x11.., viewing 0x33.. and the first keyGen case.
    spending_seed = bytes([0x51]) * 32
    kg = t1["keygen"][1]
    kem_seed = bytes.fromhex(kg["d"]) + bytes.fromhex(kg["z"])
    v_ec_seed = bytes([0x53]) * 32
    assert vp.encode_compressed(vp.mul(int.from_bytes(v_ec_seed, "big"))) == viewing_pk_ec
    delegated = v_ec_seed + kem_seed
    assert spending_seed not in (delegated[0:32], delegated[32:64], delegated[64:96]), \
        "ERC-8441's component check would reject this fixture's own keygen seed"
    keygen_seed = spending_seed + delegated
    spending_pk = vp.encode_compressed(vp.mul(int.from_bytes(spending_seed, "big")))
    spending_pt = vp.decode_compressed(spending_pk)
    meta = spending_pk + viewing_pk_ec + bytes.fromhex(kg["ek"])
    assert len(ek) == EK_BYTES and len(ct) == CT_BYTES and len(meta) == 66 + EK_BYTES

    ikm = ss_ec + ss_pq + epk + ct + viewing_pk_ec + ek
    k = hashlib.sha3_256(DS_CHANNEL + ikm).digest()
    assert k == channel_key(ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)

    # ----------------------------------------------------------------------------------
    # V5-01..V5-09 -- the channel and its memos (ERC-PPPP; ERC-WWWW Sections 2 to 7), from V5-12's
    # key. No KEM below this.
    # ----------------------------------------------------------------------------------
    big = 2**64
    counters = (1, 2, big)
    secrets = {str(i): hx(payment_secret(k, i)) for i in counters}
    v["V5-01"] = {"claim": "ss_i = SHA256(\"pq-stealth/pairwise-payment/v1\" || k_pairwise || "
                           "u128be(i)), the counter 16 bytes big-endian",
                  "given": {"k_pairwise": hx(k), "k_pairwise_from": "V5-12",
                            "counters": [str(i) for i in counters],
                            "counters_are": "decimal strings, because 2^64 is past the "
                                            "integers most JSON parsers read exactly"},
                  "expect": {"ss_by_counter": secrets,
                             "view_tag_by_counter": {i: hx(vp.view_tag(bytes.fromhex(s)))
                                                     for i, s in secrets.items()}},
                  "wrong": {
                      "counter_8_bytes": hx(hashlib.sha256(
                          DS_PAYMENT + k + (1).to_bytes(8, "big")).digest()),
                      "counter_little_endian": hx(hashlib.sha256(
                          DS_PAYMENT + k + (1).to_bytes(16, "little")).digest()),
                      "separator_appended": hx(hashlib.sha256(
                          k + u128be(1) + DS_PAYMENT).digest()),
                      "note": "each for counter 1, and each a different payment secret: the "
                              "counter is never published, so sender and scanner must encode "
                              "it the same way or every memo is lost. Counter 2^64 does not "
                              "fit in 8 bytes"}}

    ss_1, tag1, addr1 = payment(k, 1, spending_pt)
    _, tag0, addr0 = payment(k, 0, spending_pt)
    memos = []
    for i in (1, 2, 3):
        _, t, a = payment(k, i, spending_pt)
        memos.append({"counter": i, "stealthAddress": hx(a), "ephemeralPubKey": "",
                      "metadata": hx(t)})
    v["V5-02"] = {"claim": "a memo is stealthAddress, an empty ephemeralPubKey and the view "
                           "tag, and memos start at counter 1",
                  "given": {"k_pairwise": hx(k), "spending_pk": hx(spending_pk),
                            "inputs_are": "V5-12's channel key and V5-10's spending_pk"},
                  "expect": {"memos": memos, "payload_bytes": 1},
                  "wrong": {"memo_at_counter_0": {"stealthAddress": hx(addr0),
                                                  "metadata": hx(tag0)},
                            "counter_on_the_wire": hx(tag1) + hx(u128be(1)),
                            "note": "starting memos at counter 0, which no scanner tries: the "
                                    "payment that opened the channel belongs to its base "
                                    "scheme, and counter 0 is never a memo. Or publishing the "
                                    "counter, which tells every observer each payment's index "
                                    "and a channel's age"}}

    h1 = vp.h_of_ss(ss_1)[1]
    stealth_pt = vp.add(spending_pt, vp.mul(h1))
    assert vp.address_of(stealth_pt) == addr1
    spending_k = int.from_bytes(spending_seed, "big")
    stealth_sk = (spending_k + h1) % vp.N
    assert vp.mul(stealth_sk) == stealth_pt
    near_n = vp.N - 1
    near_sk = (near_n + h1) % vp.N
    near_pt = vp.add(vp.mul(near_n), vp.mul(h1))
    assert vp.mul(near_sk) == near_pt
    assert near_n + h1 >= vp.N, "the near-n case must actually need the reduction"
    v["V5-03"] = {"claim": "stealth_pk = spending_pk + H(ss_i)*G and stealth_sk = (spending_sk "
                           "+ H(ss_i)) mod n, and the two are one key pair",
                  "given": {"ss_1": hx(ss_1), "ss_1_from": "V5-01",
                            "spending_sk": hx(spending_seed),
                            "spending_pk": hx(spending_pk),
                            "spending_sk_near_n": f"{near_n:064x}"},
                  "expect": {"H_ss_1": f"{h1:064x}",
                             "stealth_pk": hx(vp.encode_compressed(stealth_pt)),
                             "stealth_sk": f"{stealth_sk:064x}",
                             "address": hx(addr1),
                             "near_n": {"stealth_pk": hx(vp.encode_compressed(near_pt)),
                                        "stealth_sk": f"{near_sk:064x}"}},
                  "wrong": {
                      "multiplicative_stealth_pk": hx(vp.encode_compressed(
                          vp.mul(h1, spending_pt))),
                      "k_pairwise_as_ss": hx(vp.encode_compressed(vp.add(
                          spending_pt, vp.mul(vp.h_of_ss(k)[1])))),
                      "near_n_reduced_mod_2_256": f"{(near_n + h1) % 2**256:064x}",
                      "note": "the tweak is additive, as in ERC-5564; hashing the channel key "
                              "itself instead of ss_1 gives one address for the whole channel; "
                              "and with spending_sk = n - 1 the sum passes n, so reducing it "
                              "mod 2^256 gives the key of a different address"}}

    uncompressed = vp.encode_uncompressed(stealth_pt)
    v["V5-04"] = {"claim": "address = keccak256(uncompressed(stealth_pk) without its 0x04 "
                           "prefix)[12..32]",
                  "given": {"stealth_pk_compressed": hx(vp.encode_compressed(stealth_pt)),
                            "stealth_pk_uncompressed": hx(uncompressed),
                            "stealth_pk_from": {"row": "V5-03",
                                                "spending_pk": hx(spending_pk),
                                                "ss_1": hx(ss_1)}},
                  "expect": {"address": hx(addr1), "eip55": vp.eip55(addr1)},
                  "wrong": {"keccak_of_compressed": hx(
                                vp.keccak256(vp.encode_compressed(stealth_pt))[12:32]),
                            "keccak_with_0x04_prefix": hx(vp.keccak256(uncompressed)[12:32]),
                            "first_20_bytes_not_last_20": hx(
                                vp.keccak256(uncompressed[1:])[0:20]),
                            "note": "each is 20 well-formed bytes and each is a different "
                                    "address nobody holds a key for"}}

    n_open = 33 + CT_BYTES
    lengths = (0, 1, 33, n_open)
    v["V5-05"] = {"claim": "under schemeId 5 a memo is the only shape -- an empty "
                           "ephemeralPubKey and a non-empty metadata -- and any other shape is "
                           "a skip at the entry point, not an error",
                  "given": {"ephemeralPubKey_lengths": list(lengths),
                            "metadata_lengths": [0, 1, 57],
                            "ephemeralPubKeys": {str(n): hx(resized(epk + ct, n))
                                                 for n in lengths},
                            "metadatas": {str(n): hx(resized(tag1, n)) for n in (0, 1, 57)},
                            "fields_are": "V5-12's epk || ct and V5-02's first memo's "
                                          "metadata, cut to each length or padded to it with "
                                          "0x11 bytes"},
                  "expect": {"outcome": "a memo if ephemeralPubKey is empty and metadata is "
                                        "not; a skip otherwise"},
                  "wrong": {"note": "raising, or propagating a library exception: anyone can "
                                    "call announce() with any bytes. Or reading a "
                                    f"{n_open}-byte ephemeralPubKey under schemeId 5 as an "
                                    "opening: an opening is a payment under its base scheme "
                                    "and carries that scheme's schemeId"}}

    token_block = (bytes.fromhex("eeeeeeee") + bytes.fromhex("ee" * 20)
                   + (10**18).to_bytes(32, "big"))
    assert len(token_block) == 56 and token_block[-1] != tag1[0]
    v["V5-06"] = {"claim": "the view tag is metadata[0], and any later bytes are ignored",
                  "given": {"stealthAddress": hx(addr1),
                            "ephemeralPubKey": "",
                            "metadata_view_tag_only": hx(tag1),
                            "metadata_with_token_block": hx(tag1) + hx(token_block),
                            "memo_is": "V5-02's memo at counter 1"},
                  "expect": {"view_tag_at_index_0": hx(tag1),
                             "outcome": "both metadata values parse, to the same view tag"},
                  "wrong": {"last_byte_of_metadata": hx(token_block[-1:]),
                            "note": "requiring metadata to be exactly one byte, which skips "
                                    "every payment from a sender that follows ERC-5564's "
                                    "token-metadata recommendation; or reading the tag off "
                                    "the end of metadata"}}

    lookahead = 20
    seq = [21, 20, 1, 1, 21, 41, 2, 22]
    window_memos = []
    for c in seq:
        _, t, a = payment(k, c, spending_pt)
        window_memos.append({"stealthAddress": hx(a), "metadata": hx(t),
                             "sent_at_counter": c})
    outcomes = window_outcomes(k, spending_pt, lookahead, seq)
    assert outcomes == ["skip", "match at counter 20", "match at counter 1", "skip",
                        "match at counter 21", "match at counter 41", "skip",
                        "match at counter 22"], outcomes
    v["V5-07"] = {"claim": "the window: a memo is tried at every unmatched counter c >= 1 with "
                           "h - SCAN_LOOKAHEAD < c <= h + SCAN_LOOKAHEAD, h the highest "
                           "counter matched",
                  "given": {"k_pairwise": hx(k), "spending_pk": hx(spending_pk),
                            "SCAN_LOOKAHEAD": lookahead,
                            "state": "V5-12's channel just opened: h = 0, and counter 0 "
                                     "counts as matched, since it belongs to the opening",
                            "memos_in_order": window_memos},
                  "expect": {"outcomes": outcomes,
                             "why": ["21 > 0 + 20", "first memo inside the window",
                                     "out of order, inside the band below h = 20",
                                     "a replay of a matched counter",
                                     "inside the window above h = 20",
                                     "inside the window above h = 21",
                                     "2 <= 41 - 20, below the band",
                                     "22 > 41 - 20, inside the band"]},
                  "wrong": {"note": "trying only counters above h, which loses every memo "
                                    "included out of order; trying every counter below h, "
                                    "which makes the window unbounded; or matching a replayed "
                                    "memo again, which reports one payment twice"}}

    stealth1 = vp.add(spending_pt, vp.mul(vp.h_of_ss(payment_secret(k, 1))[1]))
    lie1 = vp.keccak256(vp.encode_uncompressed(stealth1))[12:32]
    v["V5-08"] = {"claim": "the announced stealthAddress decides a memo: the right view tag "
                           "with another address is a skip",
                  "given": {"k_pairwise": hx(k), "spending_pk": hx(spending_pk),
                            "state": "as V5-07, h = 0",
                            "memo_honest": {"stealthAddress": hx(addr1), "metadata": hx(tag1)},
                            "memo_lie": {"stealthAddress": hx(lie1), "metadata": hx(tag1)}},
                  "expect": {"honest": "match at counter 1", "lie": "skip, and h stays 0"},
                  "wrong": {"note": "matching memos on the one-byte view tag, which a memo "
                                    "for someone else carries with probability 1/256 per "
                                    "counter tried: a scanner with 100 channels and a window "
                                    "of 40 counters would match most foreign memos"}}

    entries = {"only_3": "03", "1_and_3": "0103", "only_1": "01", "empty": "",
               "zero": "00", "repeated": "0303", "decreasing": "0301", "lists_5": "0305"}
    decisions = {name: entry_decision(bytes.fromhex(e), 3) for name, e in entries.items()}
    assert [name for name, (_, memo) in decisions.items() if memo] == ["only_3", "1_and_3"]
    v["V5-09"] = {"claim": "the schemeId 5 registry entry is a non-empty, strictly increasing "
                           "list of one-byte base schemeIds, none of them 0 or 5, and a sender "
                           "sends memos on a channel only if the entry lists the channel's "
                           "base scheme",
                  "given": {"entries": entries,
                            "base_scheme": 3,
                            "channel_is": "opened by a schemeId 3 payment (ERC-KKKK)"},
                  "expect": {"well_formed": {name: wf for name, (wf, _) in decisions.items()},
                             "memos": {name: memo for name, (_, memo) in decisions.items()}},
                  "wrong": {"note": "sending memos to a recipient whose entry does not list "
                                    "the base scheme, whose scanner need not have opened the "
                                    "channel, so the memos are lost; or reading a malformed "
                                    "entry leniently -- sorting it, dropping the repeat -- "
                                    "which two wallets would then read differently. An empty "
                                    "entry is ERC-6538's unregistered"}}

    # ----------------------------------------------------------------------------------
    # V5-10..V5-16 -- the schemeId 3 key source (ERC-KKKK).
    # ----------------------------------------------------------------------------------
    v["V5-10"] = {"claim": "the schemeId 3 profile's recipient keys are ERC-8441's, and key "
                           "generation is deterministic in the seed -- the same 128 bytes "
                           "produce the same three outputs",
                  "given": {"keygen_seed": hx(keygen_seed),
                            "kem_seed_source": f"ML-KEM (d, z) of ACVP keygen tcId "
                                               f"{kg['tcId']}, so the ek below is NIST's "
                                               f"value and not this generator's"},
                  "expect": {"meta_address": hx(meta), "meta_address_bytes": len(meta),
                             "spending_pk": hx(spending_pk),
                             "viewing_pk_ec": hx(viewing_pk_ec),
                             "ek_at": f"meta_address[66:{len(meta)}]",
                             "tracking": hx(delegated), "tracking_bytes": len(delegated),
                             "master": hx(spending_seed),
                             "registered_as": "registerKeys(3, meta_address)"},
                  "wrong": {"note": "calling the KEM's randomness-taking keygen and ignoring "
                                    "kem_seed. The meta-address is still well formed and "
                                    "registration still succeeds, so nothing fails until the "
                                    "owner restores from the seed, gets a different dk, and "
                                    "can open no channel ever made to the registered ek"}}

    v["V5-11"] = {"claim": "the channel-key domain separator is the FIRST input, neither "
                           "appended nor length-prefixed",
                  "provisional": True,
                  "provisional_because": PROVISIONAL_WHY,
                  "given": {"domain_separator": DS_CHANNEL.decode(), "ikm": hx(ikm)},
                  "expect": {"k_pairwise": hx(k)},
                  "wrong": {
                      "appended": hx(hashlib.sha3_256(ikm + DS_CHANNEL).digest()),
                      "length_prefixed": hx(hashlib.sha3_256(
                          bytes([len(DS_CHANNEL)]) + DS_CHANNEL + ikm).digest()),
                      "note": "a different channel key, silently, and with it every payment "
                              "on the channel",
                  }}
    three = ss_ec + ss_pq + epk
    v["V5-12"] = {"claim": "IKM is exactly ss_ec || ss_pq || epk || ct || viewing_pk_ec || ek, "
                           "with ss_ec the x-coordinate alone",
                  "provisional": True,
                  "provisional_because": PROVISIONAL_WHY,
                  "given": {"parts": {"ss_ec": hx(ss_ec), "ss_pq": hx(ss_pq), "epk": hx(epk),
                                      "ct": hx(ct), "viewing_pk_ec": hx(viewing_pk_ec),
                                      "ek": hx(ek)},
                            "esk": f"{esk:064x}",
                            "acvp_encapsulation_tcId": en["tcId"],
                            "m": en["m"],
                            "parts_are": f"epk = esk*G and ss_ec = ECDH(esk, viewing_pk_ec).x, "
                                         f"viewing_pk_ec being V5-10's; ek, ct and ss_pq are "
                                         f"ACVP encapsulation tcId {en['tcId']}, "
                                         f"(ct, ss_pq) = ML-KEM.Encaps_internal(ek, m)"},
                  "expect": {"k_pairwise": hx(k)},
                  "wrong": {
                      "three_field_form": hx(hashlib.sha3_256(DS_CHANNEL + three).digest()),
                      "kem_only": hx(hashlib.sha3_256(b"pq-stealth/pairwise-pq/v1"
                                                      + ss_pq).digest()),
                      "ss_ec_compressed_33": hx(channel_key(
                          vp.encode_compressed(shared_pt), ss_pq, epk, ct, viewing_pk_ec, ek)),
                      "note": "any other order, and any omission -> a different channel key. "
                              "The three-field form ss_ec || ss_pq || epk is the likeliest "
                              "omission, SHA3-256(\"pq-stealth/pairwise-pq/v1\" || ss_pq) is "
                              "the KEM-only channel key of a scheme with no EC half, and the "
                              "33-byte compressed shared point in place of its x-coordinate "
                              "is the likeliest ECDH encoding error",
                  }}
    ct2 = bytes.fromhex(t1["encapsulation"][1]["c"])
    v["V5-12a"] = {"claim": "ct is bound in",
                   "given": {"ct_a": hx(ct), "ct_b": hx(ct2),
                             "ct_b_is": f"the c of ACVP encapsulation tcId "
                                        f"{t1['encapsulation'][1]['tcId']}",
                             "everything_else": "V5-12's parts"},
                   "expect": {"k_a": hx(k),
                              "k_b": hx(channel_key(ss_ec, ss_pq, epk, ct2, viewing_pk_ec, ek)),
                              "assertion": "different"},
                   "wrong": {"note": "the same key. Hashing both ciphertexts in is what lets "
                                     "the combiner stay IND-CCA when only one component KEM "
                                     "is (Giacon-Heuer-Poettering, PKC 2018; the "
                                     "KeyCombineCCA_H of SP 800-227 Section 4.6.3)"}}
    vpk2 = vp.encode_compressed(vp.mul(int.from_bytes(bytes([0x55]) * 32, "big")))
    v["V5-12b"] = {"claim": "viewing_pk_ec is bound in",
                   "given": {"viewing_pk_ec_a": hx(viewing_pk_ec),
                             "viewing_pk_ec_b": hx(vpk2),
                             "viewing_ec_b": hx(bytes([0x55]) * 32),
                             "everything_else": "V5-12's parts"},
                   "expect": {"k_a": hx(k),
                              "k_b": hx(channel_key(ss_ec, ss_pq, epk, ct, vpk2, ek)),
                              "assertion": "different"},
                   "wrong": {"note": "the same key: nothing would bind the channel to the "
                                     "recipient's identity"}}
    flipped = bytes([epk[0] ^ 0x01]) + epk[1:]
    v["V5-12c"] = {"claim": "epk MUST be bound in",
                   "given": {"epk": hx(epk), "epk_parity_flipped": hx(flipped),
                             "everything_else": "V5-12's parts"},
                   "expect": {"k_a": hx(k),
                              "k_b": hx(channel_key(ss_ec, ss_pq, flipped, ct, viewing_pk_ec,
                                                    ek)),
                              "assertion": "different"},
                   "wrong": {"note": "the same key -- the flipped point has the same "
                                     "x-coordinate, so without epk in the IKM this is a "
                                     "replay with a different-looking opening"}}

    # V5-13: the same six inputs under ERC-8441's separator give ERC-8441's payment secret, and
    # the schemeId 3 announcement built from it IS the opening.
    ss3, tag3, addr3 = erc8441_payment(ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek, spending_pt)
    assert ss3 != k
    v["V5-13"] = {"claim": "the opening is ERC-8441's schemeId 3 announcement, unchanged, and "
                           "the channel key is not its payment secret",
                  "given": {"everything_else": "V5-12's parts",
                            "erc8441_domain_separator": DS_HYBRID_ERC8441.decode(),
                            "spending_pk": hx(spending_pk)},
                  "expect": {"ss_3": hx(ss3),
                             "announcement": {"schemeId": 3,
                                              "stealthAddress": hx(addr3),
                                              "ephemeralPubKey": hx(epk + ct),
                                              "metadata": hx(tag3)},
                             "k_pairwise": hx(k),
                             "assertion": "k_pairwise differs from ss_3"},
                  "wrong": {"k_from_erc8441_separator": hx(ss3),
                            "k_from_ss_3": hx(hashlib.sha3_256(DS_CHANNEL + ss3).digest()),
                            "note": "reusing \"pq-stealth/hybrid-payment/v1\" for the channel "
                                    "key, which makes it the base payment's secret, so that "
                                    "secret and one memo key would give the master key; or "
                                    "deriving the channel key from ss_3 alone, which hands the "
                                    "channel to anyone given that one payment's secret"}}

    dv = next(c for c in t1["decapsulation"] if c["reason"] == "valid decapsulation")
    dk_v = bytes.fromhex(dv["dk"])
    ek_v = dk_v[EK_IN_DK]
    assert hashlib.sha3_256(ek_v).digest() == dk_v[H_EK_IN_DK], \
        "ek is not embedded in this dk where FIPS 203 puts it"
    ct_v = bytes.fromhex(dv["c"])
    ss_pq_v = bytes.fromhex(dv["k"])
    ss3_v, tag3_v, addr3_v = erc8441_payment(ss_ec, ss_pq_v, epk, ct_v, viewing_pk_ec, ek_v,
                                              spending_pt)
    k_v = channel_key(ss_ec, ss_pq_v, epk, ct_v, viewing_pk_ec, ek_v)
    stealth_v = vp.add(spending_pt, vp.mul(vp.h_of_ss(ss3_v)[1]))
    lie = vp.keccak256(vp.encode_uncompressed(stealth_v))[12:32]
    assert lie != addr3_v
    _, tag1_v, addr1_v = payment(k_v, 1, spending_pt)
    v["V5-14"] = {"claim": "the announced stealthAddress decides an opening: a matched "
                           "schemeId 3 payment opens its channel at h = 0, and one whose view "
                           "tag matches and whose address does not opens nothing",
                  "given": {"acvp_decapsulation_tcId": dv["tcId"],
                            "acvp_reason": dv["reason"],
                            "dk": ACVP_DK.format(tc=dv["tcId"]),
                            "ek": hx(ek_v),
                            "ek_source": EK_SOURCE,
                            "viewing_ec": hx(v_ec_seed),
                            "viewing_pk_ec": hx(viewing_pk_ec),
                            "spending_pk": hx(spending_pk),
                            "recipient_is": RECIPIENT_EXPANDED.format(tc=dv["tcId"]),
                            "opening": {"schemeId": 3,
                                        "ephemeralPubKey": hx(epk + ct_v),
                                        "metadata": hx(tag3_v)},
                            "stealthAddress_honest": hx(addr3_v),
                            "stealthAddress_lie": hx(lie)},
                  "expect": {"ss_ec": hx(ss_ec), "ss_pq": hx(ss_pq_v), "ss_3": hx(ss3_v),
                             "view_tag": hx(tag3_v),
                             "stealth_pk": hx(vp.encode_compressed(stealth_v)),
                             "address": hx(addr3_v),
                             "k_pairwise": hx(k_v),
                             "first_memo": {"counter": 1, "stealthAddress": hx(addr1_v),
                                            "metadata": hx(tag1_v)},
                             "honest": "match at counter 0, and the channel is opened at h = 0",
                             "lie": "skip, and no channel is opened"},
                  "wrong": {"note": "deciding on the one-byte view tag, which matches in both "
                                    "and lets 1 in 256 foreign schemeId 3 payments through: "
                                    "such a scanner reports a payment at an address the "
                                    "announcement does not name, and opens a channel on it"}}

    dc = next(c for c in t1["decapsulation"] if c["reason"] == "modified ciphertext")
    dk_r = bytes.fromhex(dc["dk"])
    ek_r = dk_r[EK_IN_DK]
    assert hashlib.sha3_256(ek_r).digest() == dk_r[H_EK_IN_DK], \
        "ek is not embedded in this dk where FIPS 203 puts it"
    ct_r = bytes.fromhex(dc["c"])
    ss_pq_r = bytes.fromhex(dc["k"])
    ss3_r, tag3_r, addr3_r = erc8441_payment(ss_ec, ss_pq_r, epk, ct_r, viewing_pk_ec, ek_r,
                                              spending_pt)
    k_r = channel_key(ss_ec, ss_pq_r, epk, ct_r, viewing_pk_ec, ek_r)
    announced_tag = bytes([tag3_r[0] ^ 0x01])
    v["V5-15"] = {"claim": "a view-tag mismatch is a skip that opens nothing -- and "
                           "decapsulation does not fail",
                  "given": {"acvp_decapsulation_tcId": dc["tcId"],
                            "acvp_reason": dc["reason"],
                            "dk": ACVP_DK.format(tc=dc["tcId"]),
                            "ek": hx(ek_r),
                            "ek_source": EK_SOURCE,
                            "viewing_ec": hx(v_ec_seed),
                            "viewing_pk_ec": hx(viewing_pk_ec),
                            "spending_pk": hx(spending_pk),
                            "recipient_is": RECIPIENT_EXPANDED.format(tc=dc["tcId"]),
                            "opening": {"schemeId": 3,
                                        "stealthAddress": hx(addr3_r),
                                        "ephemeralPubKey": hx(epk + ct_r),
                                        "metadata": hx(announced_tag)}},
                  "expect": {"decapsulation": "returns 32 bytes and does NOT fail",
                             "ss_ec": hx(ss_ec),
                             "ss_pq": hx(ss_pq_r),
                             "ss_3": hx(ss3_r),
                             "derived_view_tag": hx(tag3_r),
                             "k_pairwise_if_matched": hx(k_r),
                             "outcome": "skip, and no channel is opened",
                             "outcome_with_derived_view_tag":
                                 "match at counter 0, and the channel is opened"},
                  "wrong": {"note": "opening a channel because decapsulation succeeded. It "
                                    "always does -- ML-KEM rejects implicitly, which is what "
                                    "this NIST case shows -- so such a scanner keeps one "
                                    "channel for every schemeId 3 payment anyone publishes. "
                                    "Raising on the mismatch is the other error: announce() is "
                                    "permissionless, so an error path there is a scanner "
                                    "denial of service (ERC-WWWW Section 8)"}}

    v["V5-16"] = {"claim": "a replayed opening opens one channel and reports no second "
                           "payment, and re-delivers the channel to a scanner that missed the "
                           "opening",
                  "given": {"opening": {"schemeId": 3,
                                        "stealthAddress": hx(addr3_v),
                                        "ephemeralPubKey": hx(epk + ct_v),
                                        "metadata": hx(tag3_v)},
                            "memo_at_counter_1": {"schemeId": 5,
                                                  "stealthAddress": hx(addr1_v),
                                                  "ephemeralPubKey": "",
                                                  "metadata": hx(tag1_v)},
                            "recipient_is": "V5-14's",
                            "received_in_order": {
                                "one_scanner": ["opening", "memo_at_counter_1", "opening"],
                                "missed_opening": ["memo_at_counter_1", "opening",
                                                   "memo_at_counter_1"]},
                            "missed_opening_is": "a scanner that never saw the opening (its "
                                                 "data was unavailable) scans the memo, then "
                                                 "receives the opening again, then rescans"},
                  "expect": {"k_pairwise": hx(k_v),
                             "outcomes": {
                                 "one_scanner": ["match at counter 0, channel opened",
                                                 "match at counter 1",
                                                 "skip: the channel is already open"],
                                 "missed_opening": ["skip: no open channel",
                                                    "match at counter 0, channel opened",
                                                    "match at counter 1"]},
                             "channels_open": 1, "highest_counter": 1},
                  "wrong": {"note": "opening the channel again, which rewinds h and re-reports "
                                    "old memos, or reporting counter 0 twice; or refusing a "
                                    "replayed opening outright, which leaves a scanner that "
                                    "missed it with no way to get its channel back"}}

    # ----------------------------------------------------------------------------------
    # VB-01..VB-05 -- blob delivery (ERC-BBBB), V5-14's opening with its ct in a blob. The
    # versioned hash is a placeholder: no KZG arithmetic here, and none in the reference.
    # ----------------------------------------------------------------------------------
    vh = (bytes([VERSIONED_HASH_VERSION_KZG])
          + hashlib.sha256(b"ERC-BBBB test vectors: a placeholder, not a KZG commitment")
          .digest()[1:])
    vh_is = ("a placeholder, 0x01 || SHA256(\"ERC-BBBB test vectors: a placeholder, not a KZG "
             "commitment\")[1..32]: not the versioned hash of VB-01's blob, whose KZG "
             "commitment these rows do not compute")
    fe_per_ct = field_elements_per_ct()
    blob_index = 7
    blob = bytearray(BYTES_PER_BLOB)
    place(blob, blob_index, ct_v)
    blob = bytes(blob)
    span = slice(BYTES_PER_FIELD_ELEMENT * blob_index,
                 BYTES_PER_FIELD_ELEMENT * (blob_index + fe_per_ct))
    fes = [blob[span][BYTES_PER_FIELD_ELEMENT * j:BYTES_PER_FIELD_ELEMENT * (j + 1)]
           for j in range(fe_per_ct)]
    assert fe_per_ct == 51 and max_index() == 4045
    assert all(fe[0] == 0 and int.from_bytes(fe, "big") < BLS_MODULUS for fe in fes)
    assert ct_at(blob, blob_index) == ct_v
    assert not any(blob[:span.start]) and not any(blob[span.stop:])
    padding = fe_per_ct * PAYLOAD_BYTES_PER_FIELD_ELEMENT - CT_BYTES
    assert padding == 13 and not any(fes[-1][BYTES_PER_FIELD_ELEMENT - padding:])

    def first_out_of_range(chunks: list[bytes]) -> dict:
        j = next(j for j, c in enumerate(chunks) if int.from_bytes(c, "big") >= BLS_MODULUS)
        return {"field_element": j, "value": hx(chunks[j])}

    contiguous = [ct_v[32 * j:32 * (j + 1)] for j in range(CT_BYTES // 32)]
    zero_last = [ct_v[31 * j:31 * (j + 1)].ljust(31, b"\x00") + b"\x00" for j in range(fe_per_ct)]
    v["VB-01"] = {"claim": "a ciphertext in a blob takes 51 field elements from its index, 31 "
                           "bytes into bytes 1 to 31 of each, with byte 0 zero and the 13 "
                           "bytes after the ciphertext zero",
                  "given": {"ct": hx(ct_v),
                            "ct_is": f"V5-14's: the c of ACVP decapsulation tcId {dv['tcId']}",
                            "index": blob_index},
                  "expect": {"field_elements_from": blob_index,
                             "field_elements": [hx(fe) for fe in fes],
                             "padding_bytes": padding,
                             "bls_modulus": f"{BLS_MODULUS:064x}",
                             "every_field_element_below_the_modulus": True,
                             "blob_elsewhere": "zero"},
                  "wrong": {"thirty_two_bytes_per_field_element": first_out_of_range(contiguous),
                            "zero_byte_last": first_out_of_range(zero_last),
                            "note": "packing 32 ciphertext bytes per field element, or putting "
                                    "the zero byte last: field elements are big-endian, and "
                                    "the one shown is at or above the BLS12-381 modulus, so "
                                    "the blob is invalid and no transaction carries it"}}

    blob_form = epk + vh + blob_index.to_bytes(2, "big")
    ds_blob = b"pq-stealth/hybrid-payment-blob/v1"
    ss3_blob_ds = channel_key(ss_ec, ss_pq_v, epk, ct_v, viewing_pk_ec, ek_v, ds_blob)
    calldata_form = {"schemeId": 3, "stealthAddress": hx(addr3_v),
                     "ephemeralPubKey": hx(epk + ct_v), "metadata": hx(tag3_v)}
    blob_announcement = {"schemeId": 3, "stealthAddress": hx(addr3_v),
                         "ephemeralPubKey": hx(blob_form), "metadata": hx(tag3_v)}
    le_index = int.from_bytes(blob_index.to_bytes(2, "little"), "big")
    assert le_index <= max_index() and ct_at(blob, le_index) == bytes(CT_BYTES)
    v["VB-02"] = {"claim": "the blob form is announce(3, address(ss_3), epk || versioned_hash "
                           "|| u16be(index), view_tag(ss_3)): the calldata form's payment, "
                           "with ct moved to the blob and its secret, address, view tag and "
                           "channel key unchanged",
                  "given": {"calldata_form": calldata_form,
                            "calldata_form_is": "V5-14's opening",
                            "versioned_hash": hx(vh), "versioned_hash_is": vh_is,
                            "index": blob_index},
                  "expect": {"blob_form": blob_announcement,
                             "ephemeral_pub_key_bytes": len(blob_form),
                             "ss_3": hx(ss3_v), "k_pairwise": hx(k_v),
                             "same_as": "V5-14's ss_3, address, view tag and k_pairwise"},
                  "wrong": {"index_little_endian": {
                                "ephemeralPubKey": hx(epk + vh + blob_index.to_bytes(2, "little")),
                                "reads_field_element": le_index,
                                "ct_read": "1568 zero bytes: VB-01's blob is zero there"},
                            "blob_domain_separator": {
                                "domain_separator": ds_blob.decode(),
                                "ss_3": hx(ss3_blob_ds),
                                "stealthAddress": hx(address_of_ss(spending_pt, ss3_blob_ds))},
                            "note": "a big-endian index read little-endian points elsewhere in "
                                    "the blob; and a blob form with its own payment secret "
                                    "pays an address no ERC-8441 scanner derives, and is not "
                                    "the same payment as its calldata form, so announcing it "
                                    "again in calldata does not recover it"}}

    def form_case(name: str, scheme_id: int, e: bytes, md: bytes) -> tuple[dict, dict]:
        return ({"name": name, "schemeId": scheme_id, "stealthAddress": hx(addr3_v),
                 "ephemeralPubKey": hx(e), "metadata": hx(md)},
                {"name": name, **blob_form_of(scheme_id, e, md)})

    def with_index(i: int) -> bytes:
        return blob_form[:65] + i.to_bytes(2, "big")

    def with_version(b: int) -> bytes:
        return blob_form[:33] + bytes([b]) + blob_form[34:]

    off_curve = b"\x02" + b"\xff" * 32
    assert not is_point(off_curve)
    cases = [form_case(*c) for c in [
        ("blob form", 3, blob_form, tag3_v),
        ("blob form, token metadata", 3, blob_form, tag3_v + b"\xee" * 56),
        ("calldata form", 3, epk + ct_v, tag3_v),
        ("empty", 3, b"", tag3_v),
        ("33 bytes", 3, epk, tag3_v),
        ("66 bytes", 3, blob_form[:66], tag3_v),
        ("68 bytes", 3, blob_form + b"\x00", tag3_v),
        ("1600 bytes", 3, (epk + ct_v)[:1600], tag3_v),
        ("1602 bytes", 3, epk + ct_v + b"\x00", tag3_v),
        ("index 4045", 3, with_index(4045), tag3_v),
        ("index 4046", 3, with_index(4046), tag3_v),
        ("index 65535", 3, with_index(65535), tag3_v),
        ("version 0x00", 3, with_version(0x00), tag3_v),
        ("version 0x02", 3, with_version(0x02), tag3_v),
        ("epk off the curve", 3, off_curve + blob_form[33:], tag3_v),
        ("no metadata", 3, blob_form, b""),
        ("schemeId 5", 5, blob_form, tag3_v),
        ("schemeId 1", 1, blob_form, tag3_v),
    ]]
    v["VB-03"] = {"claim": "a schemeId 3 announcement is the calldata form at 1601 bytes, the "
                           "blob form at 67 with version byte 0x01 and an index of at most "
                           "4045, and otherwise a skip; the blob form is schemeId 3's alone",
                  "given": {"announcements": [c for c, _ in cases],
                            "built_from": "VB-02's blob form and V5-14's opening"},
                  "expect": {"forms": [f for _, f in cases]},
                  "wrong": {"note": "reading a 67-byte field under schemeId 5, where only an "
                                    "empty one is a memo; accepting an index past 4045, whose "
                                    "ciphertext would run off the blob; or accepting another "
                                    "version, whose commitment this form does not define"}}

    ct_off_by_one = ct_at(blob, blob_index + 1)
    assert ct_off_by_one == ct_v[31:] + bytes(31)
    v["VB-04"] = {"claim": "a scanner reads ct from the blob the announcement names, at its "
                           "index, and matches the payment as ERC-KKKK Section 6 does; with no "
                           "blob of that versioned hash in the announcement's block the "
                           "announcement is a skip, and with the blob unobtainable it is held "
                           "unresolved and nothing is reported",
                  "given": {"blob_form": blob_announcement,
                            "blob_is": "VB-01's: zero except field elements 7 to 57",
                            "recipient_is": "V5-14's",
                            "acvp_decapsulation_tcId": dv["tcId"]},
                  "expect": {"ct_read_is": "V5-14's ct",
                             "ss_3": hx(ss3_v), "view_tag": hx(tag3_v),
                             "address": hx(addr3_v), "k_pairwise": hx(k_v),
                             "first_memo": {"counter": 1, "stealthAddress": hx(addr1_v),
                                            "metadata": hx(tag1_v)},
                             "by_lookup": {
                                 "read": "match at counter 0, channel opened",
                                 "not_in_block": "skip",
                                 "unavailable": "held unresolved, nothing reported"}},
                  "wrong": {"index_off_by_one": {
                                "index": blob_index + 1,
                                "ct_read": "ct[31..1568] followed by 31 zero bytes"},
                            "note": "reading another field element than the index names gives "
                                    "other bytes, which decapsulate to a pseudorandom ss_pq "
                                    "and open nothing. Treating an unobtainable blob as a skip "
                                    "is the other error: the payment is then lost for good, "
                                    "where holding it lets it be recovered"}}

    # VB-05: unresolved announcements and their recovery, run from the prose. The recipient
    # holds V5-14's KEM key, which NIST gives in expanded form with one ciphertext, ct_v, and
    # its ss_pq: every delivery below carries ct_v, and a wrong one differs in epk or in the
    # held announcement's address. A wrong ct under that key has no NIST ss_pq (PLAN).
    v_scalar = int.from_bytes(v_ec_seed, "big")

    def authenticates(entry: dict, epk_d: bytes, ct_d: bytes) -> bool:
        """ERC-KKKK Section 6 for delivered data against a held announcement's fields."""
        assert ct_d == ct_v, "only ct_v has a NIST ss_pq under this recipient's key"
        ss_ec_d = vp.mul(v_scalar, vp.decode_compressed(epk_d))[0].to_bytes(32, "big")
        _, tag_d, addr_d = erc8441_payment(ss_ec_d, ss_pq_v, epk_d, ct_d, viewing_pk_ec,
                                           ek_v, spending_pt)
        return tag_d == entry["tag"] and addr_d == entry["addr"]

    held_forms = {"honest": {"epk": epk, "vh": vh, "index": blob_index, "tag": tag3_v,
                             "addr": addr3_v},
                  "lie": {"epk": epk, "vh": vh, "index": blob_index, "tag": tag3_v,
                          "addr": lie}}
    deliveries = {"epk_ct": epk + ct_v, "flipped_epk_ct": flipped + ct_v}

    def recovery(steps: list[dict]) -> tuple[list[str], int]:
        channels: dict[bytes, dict] = {}
        held: list[tuple[int, dict]] = []
        out = []

        def resolve(data: bytes) -> tuple[int, dict] | None:
            for at, (block, entry) in enumerate(held):
                if entry["epk"] == data[:33] and authenticates(entry, data[:33], data[33:]):
                    return held.pop(at)
            return None

        for st in steps:
            item = st["item"]
            if item == "blob form, blob unavailable":
                entry = held_forms[st["announcement"]]
                if any(e == entry for _, e in held):
                    first = next(b for b, e in held if e == entry)
                    out.append(f"held already, from block {first}")
                else:
                    held.append((st["block"], entry))
                    out.append("held unresolved, nothing reported")
            elif item == "memo at counter 1":
                ch = channels.get(k_v)
                if ch is None:
                    out.append("skip: no open channel")
                    continue
                _, t, a = payment(k_v, 1, spending_pt)
                assert (t, a) == (tag1_v, addr1_v)
                if 1 in ch["matched"]:
                    out.append("skip")
                else:
                    ch["matched"].add(1)
                    out.append("match at counter 1")
            elif item == "delivered":
                found = resolve(deliveries[st["data"]])
                if found is None:
                    out.append("skip: authenticates against nothing held")
                elif k_v in channels:
                    out.append("skip: the channel is already open, and the held "
                               "announcement is resolved")
                else:
                    channels[k_v] = {"matched": {0}}
                    out.append(f"match at counter 0, channel opened, rescan from block "
                               f"{found[0]}")
            elif item == "calldata form":
                assert authenticates(held_forms["honest"], epk, ct_v)
                opened_now = k_v not in channels
                channels.setdefault(k_v, {"matched": {0}})
                text = ("match at counter 0, channel opened" if opened_now
                        else "skip: the channel is already open")
                if resolve(epk + ct_v) is not None:
                    text += ", and the held announcement is resolved"
                out.append(text)
            elif item == "verified blob":
                named = [(b, e) for b, e in held if e["vh"] == vh]
                held[:] = [(b, e) for b, e in held if e["vh"] != vh]
                texts = []
                for block, entry in named:
                    ct_d = ct_at(blob, entry["index"])
                    if not authenticates(entry, entry["epk"], ct_d):
                        texts.append("decided: skip")
                    elif k_v in channels:
                        texts.append("decided: the channel is already open")
                    else:
                        channels[k_v] = {"matched": {0}}
                        texts.append(f"match at counter 0, channel opened, rescan from "
                                     f"block {block}")
                out.append("; ".join(texts) if texts else "nothing held names it")
            else:
                raise AssertionError(item)
        return out, len(held)

    def unavailable(name: str, block: int) -> dict:
        return {"item": "blob form, blob unavailable", "announcement": name, "block": block}

    sequences = {
        "late_delivery": [unavailable("honest", 100),
                          {"item": "memo at counter 1"},
                          {"item": "delivered", "data": "epk_ct"},
                          {"item": "memo at counter 1"},
                          {"item": "calldata form"}],
        "announced_again_in_calldata": [unavailable("honest", 100),
                                        {"item": "calldata form"},
                                        {"item": "delivered", "data": "epk_ct"}],
        "wrong_data": [unavailable("lie", 100),
                       {"item": "delivered", "data": "epk_ct"},
                       {"item": "delivered", "data": "flipped_epk_ct"}],
        "archived_blob": [unavailable("honest", 100),
                          unavailable("honest", 140),
                          {"item": "verified blob"}],
    }
    results = {name: recovery(steps) for name, steps in sequences.items()}
    assert results["late_delivery"][0][2].endswith("rescan from block 100")
    assert results["wrong_data"][1] == 1
    v["VB-05"] = {"claim": "a held announcement reports nothing until data delivered for it "
                           "authenticates under ERC-KKKK Section 6: epk || ct from anyone, the "
                           "same payment announced again in the calldata form, or a blob "
                           "checked against its versioned hash. Data that does not "
                           "authenticate leaves it held, and the channel is opened once",
                  "given": {"held": {
                                "honest": blob_announcement,
                                "lie": {**blob_announcement, "stealthAddress": hx(lie)}},
                            "held_are": "VB-02's blob form, and the same with V5-14's lying "
                                        "address",
                            "delivered": {name: hx(d) for name, d in deliveries.items()},
                            "delivered_are": "V5-14's epk || ct; and the same ct after V5-12c's "
                                             "epk, its parity byte flipped",
                            "calldata_form": calldata_form,
                            "memo_at_counter_1": {"schemeId": 5,
                                                  "stealthAddress": hx(addr1_v),
                                                  "ephemeralPubKey": "",
                                                  "metadata": hx(tag1_v)},
                            "verified_blob_is": "VB-01's blob, checked against the versioned "
                                                "hash by the caller",
                            "recipient_is": "V5-14's",
                            "sequences": [{"name": name, "steps": steps}
                                          for name, steps in sequences.items()]},
                  "expect": {"k_pairwise": hx(k_v),
                             "outcomes": [{"name": name, "outcomes": out, "held_after": n}
                                          for name, (out, n) in results.items()]},
                  "wrong": {"note": "reporting a held announcement as a payment, or as no "
                                    "payment, before anything authenticates; dropping it when "
                                    "delivered data fails to authenticate, which lets anyone "
                                    "who sends wrong data first cancel the recovery; or "
                                    "reporting the payment again when the calldata form and "
                                    "the delivered data both arrive"}}

    # ----------------------------------------------------------------------------------
    # V5-17..V5-19 -- the reply stream (ERC-WWWW Section 9), from V5-12's key and an
    # initiator's reply key. No KEM.
    # ----------------------------------------------------------------------------------
    reply_seed = bytes([0x61]) * 32
    reply_k = int.from_bytes(reply_seed, "big")
    reply_pt = vp.mul(reply_k)
    reply_pk = vp.encode_compressed(reply_pt)
    reply_memos = []
    for i in (1, 2, 3):
        ss_r, t, a = payment(k, i, reply_pt, DS_PAYMENT_REPLY)
        reply_memos.append({"counter": i, "ss": hx(ss_r), "stealthAddress": hx(a),
                            "ephemeralPubKey": "", "metadata": hx(t)})
    ss_r1, tag_r1, addr_r1 = payment(k, 1, reply_pt, DS_PAYMENT_REPLY)
    assert ss_r1 == stream_secret(DS_PAYMENT_REPLY, k, 1) != payment_secret(k, 1)
    reply_stealth_sk = (reply_k + vp.h_of_ss(ss_r1)[1]) % vp.N
    assert vp.address_of(vp.mul(reply_stealth_sk)) == addr_r1
    _, _, addr_payment_label = payment(k, 1, reply_pt)
    _, _, addr_responders_key = payment(k, 1, spending_pt, DS_PAYMENT_REPLY)
    v["V5-17"] = {"claim": "a reply memo is a memo on the stream "
                           "\"pq-stealth/pairwise-payment-reply/v1\" paying the initiator's "
                           "reply_pk, and its stealth key is (reply_sk + H(ss_i)) mod n",
                  "given": {"k_pairwise": hx(k), "reply_sk": hx(reply_seed),
                            "reply_pk": hx(reply_pk),
                            "inputs_are": "V5-12's channel key, and a reply key the initiator "
                                          "sent in ERC-NNNN VN-03's note",
                            "counters": [1, 2, 3]},
                  "expect": {"memos": reply_memos,
                             "stealth_sk_at_counter_1": f"{reply_stealth_sk:064x}"},
                  "wrong": {"payment_label_address_at_counter_1": hx(addr_payment_label),
                            "responders_key_address_at_counter_1": hx(addr_responders_key),
                            "note": "each is an address the initiator's reply window never "
                                    "derives: the payment stream's label, which also gives "
                                    "the reply memo at counter i the forward memo's secret; "
                                    "or the responder's own spending_pk, which pays the "
                                    "responder"}}

    _, tag_f1, addr_f1 = payment(k, 1, spending_pt)
    _, tag_x1, addr_x1 = payment(k, 1, reply_pt)
    offered = {"reply_memo_at_counter_1": (tag_r1, addr_r1),
               "payment_memo_at_counter_1": (tag_f1, addr_f1),
               "reply_pk_under_the_payment_label": (tag_x1, addr_x1)}
    initiator_sees = memo_outcomes(k, DS_PAYMENT_REPLY, reply_pt, lookahead,
                                   list(offered.values()))
    responder_sees = memo_outcomes(k, DS_PAYMENT, spending_pt, lookahead,
                                   list(offered.values()))
    assert initiator_sees == ["match at counter 1", "skip", "skip"], initiator_sees
    assert responder_sees == ["skip", "match at counter 1", "skip"], responder_sees
    v["V5-18"] = {"claim": "the payment and reply streams are separate: the initiator's reply "
                           "window matches reply memos only, and the responder's payment "
                           "window payment memos only",
                  "given": {"k_pairwise": hx(k), "spending_pk": hx(spending_pk),
                            "reply_pk": hx(reply_pk), "SCAN_LOOKAHEAD": lookahead,
                            "state": "both windows just opened, h = 0",
                            "memos_in_order": [{"name": name, "stealthAddress": hx(a),
                                                "metadata": hx(t)}
                                               for name, (t, a) in offered.items()]},
                  "expect": {"initiator_reply_window": dict(zip(offered, initiator_sees)),
                             "responder_payment_window": dict(zip(offered, responder_sees))},
                  "wrong": {"note": "one label for both directions, which gives a payment and "
                                    "a reply memo at the same counter one secret (ERC-PPPP "
                                    "Section 4); or the initiator scanning its reply key under "
                                    "the payment label, which finds no conforming reply memo"}}

    other_seed = bytes([0x62]) * 32
    other_pk = vp.encode_compressed(vp.mul(int.from_bytes(other_seed, "big")))
    received = {"none": [], "one": [reply_pk], "repeated": [reply_pk, reply_pk],
                "conflicting": [reply_pk, other_pk],
                "conflict_then_the_first_again": [reply_pk, other_pk, reply_pk]}
    decided = {name: reply_key_decision(keys) for name, keys in received.items()}
    assert decided == {"none": None, "one": reply_pk, "repeated": reply_pk,
                       "conflicting": None, "conflict_then_the_first_again": None}
    v["V5-19"] = {"claim": "a responder sends reply memos only once it has matched a reply-key "
                           "note, and never on a channel whose reply-key notes carried "
                           "different keys",
                  "given": {"key_A": hx(reply_pk), "key_A_is": "V5-17's reply_pk",
                            "key_B": hx(other_pk), "key_B_sk": hx(other_seed),
                            "reply_keys_matched_in_order": {
                                name: [hx(key) for key in keys]
                                for name, keys in received.items()}},
                  "expect": {"reply_memos_pay": {name: hx(key) if key else None
                                                 for name, key in decided.items()},
                             "null_means": "no reply memo may be sent on the channel"},
                  "wrong": {"latest_key_wins": {"conflicting": hx(other_pk),
                                                "conflict_then_the_first_again": hx(reply_pk)},
                            "first_key_wins": {"conflicting": hx(reply_pk),
                                               "conflict_then_the_first_again": hx(reply_pk)},
                            "note": "following the latest key lets anyone else who holds the "
                                    "channel key, such as a holder of the responder's "
                                    "tracking key under ERC-KKKK, redirect the replies; "
                                    "keeping the first key ignores the evidence that the "
                                    "channel key is no longer the two parties' alone"}}

    # ----------------------------------------------------------------------------------
    # VN-01..VN-07 -- encrypted notes (ERC-NNNN), from V5-12's key. The AEAD is
    # tools/gcmsiv.py, checked against RFC 8452's vectors by test-gen-vectors.py.
    # ----------------------------------------------------------------------------------
    note_labels = {"forward": DS_NOTE, "reply": DS_NOTE_REPLY}
    by_stream = {name: {str(i): {"s": hx(stream_secret(label, k, i)),
                                 "note_key": hx(note_key(stream_secret(label, k, i))),
                                 "note_tag": hx(note_tag(stream_secret(label, k, i)))}
                        for i in (1, 2)}
                 for name, label in note_labels.items()}
    s_f1 = stream_secret(DS_NOTE, k, 1)
    assert len({s_f1, stream_secret(DS_NOTE_REPLY, k, 1), payment_secret(k, 1),
                stream_secret(DS_PAYMENT_REPLY, k, 1)}) == 4
    v["VN-01"] = {"claim": "s = SHA256(label || k_pairwise || u128be(i)) under each note "
                           "stream's label, note_key = SHA256(\"pq-stealth/note-key/v1\" || s) "
                           "and note_tag = SHA256(\"pq-stealth/note-tag/v1\" || s)[0..8]",
                  "given": {"k_pairwise": hx(k), "k_pairwise_from": "ERC-KKKK V5-12",
                            "labels": {name: label.decode()
                                       for name, label in note_labels.items()},
                            "counters": [1, 2]},
                  "expect": {"by_stream_and_counter": by_stream},
                  "wrong": {"payment_label_secret_at_counter_1": hx(payment_secret(k, 1)),
                            "note_tag_cut_from_note_key": hx(note_key(s_f1)[:NOTE_TAG_BYTES]),
                            "s_as_note_key": hx(s_f1),
                            "note": "the payment stream's secret, which a note would then "
                                    "share with the memo at the same counter; a tag cut from "
                                    "the key, which publishes 64 bits of it; or s used as the "
                                    "key directly, which leaves no separation between the "
                                    "tag's hash and the key"}}

    body = b"invoice 42"
    nk1, nt1 = note_key(s_f1), note_tag(s_f1)
    plaintext = bytes([0x01]) + body
    sealed = gcmsiv.seal(nk1, bytes(12), plaintext)
    data_note = nt1 + sealed
    assert data_note == note(DS_NOTE, k, 1, 0x01, body)
    assert len(data_note) == len(body) + NOTE_MIN_BYTES
    auth_key, enc_key = gcmsiv.derive_keys(nk1, bytes(12))
    v["VN-02"] = {"claim": "a note is note_tag || Seal(note_key, 0^12, type || body, \"\") "
                           "under AEAD_AES_256_GCM_SIV: the nonce twelve zero bytes, the "
                           "associated data empty, and the type inside the ciphertext",
                  "given": {"k_pairwise": hx(k), "stream": "forward", "counter": 1,
                            "type": "01", "body": hx(body), "body_ascii": body.decode()},
                  "expect": {"s": hx(s_f1), "note_key": hx(nk1), "note_tag": hx(nt1),
                             "plaintext": hx(plaintext),
                             "rfc8452_intermediates": {
                                 "message_authentication_key": hx(auth_key),
                                 "message_encryption_key": hx(enc_key),
                                 "tag": hx(sealed[-gcmsiv.TAG_BYTES:])},
                             "note": hx(data_note), "note_bytes": len(data_note)},
                  "wrong": {"counter_as_nonce": hx(
                                nt1 + gcmsiv.seal(nk1, (1).to_bytes(12, "big"), plaintext)),
                            "note_tag_as_associated_data": hx(
                                nt1 + gcmsiv.seal(nk1, bytes(12), plaintext, nt1)),
                            "type_outside_the_ciphertext": hx(
                                nt1 + bytes([0x01]) + gcmsiv.seal(nk1, bytes(12), body)),
                            "note": "each carries the right note tag and fails Open at a "
                                    "conforming scanner, so the note is lost without an "
                                    "error; and a type in the clear tells observers what a "
                                    "note is"}}

    s_f2 = stream_secret(DS_NOTE, k, 2)
    key_note = note(DS_NOTE, k, 2, 0x02, reply_pk)
    read = note_outcomes(k, DS_NOTE, lookahead, [data_note, key_note])
    assert [r["outcome"] for r in read] == ["match at counter 1", "match at counter 2"]
    assert read[1]["reply_key"] == hx(reply_pk) and read[0]["reply_key"] is None
    v["VN-03"] = {"claim": "a reply-key note is type 02 with the 33-byte compressed reply_pk as "
                           "its body, on the forward stream, and the responder takes reply_pk "
                           "from it",
                  "given": {"k_pairwise": hx(k), "stream": "forward", "counter": 2,
                            "type": "02", "reply_pk": hx(reply_pk),
                            "reply_pk_is": "ERC-WWWW V5-17's",
                            "sent_after": "VN-02's data note, at counter 1"},
                  "expect": {"note_tag": hx(note_tag(s_f2)), "note": hx(key_note),
                             "note_bytes": len(key_note),
                             "responder_reads": read,
                             "reply_memos_pay": hx(reply_pk)},
                  "wrong": {"uncompressed_key_body": hx(note(
                                DS_NOTE, k, 2, 0x02, vp.encode_uncompressed(reply_pt))),
                            "note": "a 65-byte uncompressed key, which a conforming responder "
                                    "matches and takes no key from, so no reply memo is ever "
                                    "sent"}}

    sent_at = [2, 1, 1, 23, 22, 23]
    window_notes = [note(DS_NOTE, k, c, 0x01, f"note {c}".encode()) for c in sent_at]
    read = note_outcomes(k, DS_NOTE, lookahead, window_notes)
    assert [r["outcome"] for r in read] == [
        "match at counter 2", "match at counter 1", "skip", "skip", "match at counter 22",
        "match at counter 23"], read
    v["VN-04"] = {"claim": "notes use the channel's window: any order inside it, a replay "
                           "matches once, and a note past h + SCAN_LOOKAHEAD waits until the "
                           "window reaches it",
                  "given": {"k_pairwise": hx(k), "stream": "forward",
                            "SCAN_LOOKAHEAD": lookahead, "state": "just opened, h = 0",
                            "notes_in_order": [{"sent_at_counter": c, "note": hx(n)}
                                               for c, n in zip(sent_at, window_notes)],
                            "bodies_are": "type 01, \"note <counter>\" in ASCII"},
                  "expect": {"outcomes": [r["outcome"] for r in read],
                             "why": ["inside (0, 20]", "below h = 2, unmatched",
                                     "a replay of a matched counter", "23 > 2 + 20",
                                     "inside (2, 22]", "now inside (22, 42]"]},
                  "wrong": {"note": "trying only counters above h, which loses a note "
                                    "delivered out of order; or matching a replayed note "
                                    "again, which reports one message twice"}}

    altered = {"ciphertext_byte_flipped": nt1 + bytes([sealed[0] ^ 1]) + sealed[1:],
               "aead_tag_byte_flipped": data_note[:-1] + bytes([data_note[-1] ^ 1]),
               "one_byte_short": data_note[:-1],
               "tag_with_zero_ciphertext": nt1 + bytes(len(sealed))}
    read = note_outcomes(k, DS_NOTE, lookahead, [*altered.values(), data_note])
    assert [r["outcome"] for r in read] == ["skip"] * 4 + ["match at counter 1"], read
    v["VN-05"] = {"claim": "the AEAD decides: a note whose note tag matches and whose Open "
                           "fails is a skip, and its counter is not recorded",
                  "given": {"k_pairwise": hx(k), "stream": "forward",
                            "state": "just opened, h = 0",
                            "notes_in_order": [{"name": name, "note": hx(n)}
                                               for name, n in [*altered.items(),
                                                               ("genuine", data_note)]],
                            "genuine_is": "VN-02's note; each altered note carries its tag"},
                  "expect": {"outcomes": dict(zip([*altered, "genuine"],
                                                  [r["outcome"] for r in read]))},
                  "wrong": {"note": "accepting on the 8-byte note tag, which reports four "
                                    "notes the channel's other party never sent; or "
                                    "recording the counter on a tag match, which turns the "
                                    "genuine note that follows into a skip"}}

    same = b"same body"
    fwd_note = note(DS_NOTE, k, 1, 0x01, same)
    back_note = note(DS_NOTE_REPLY, k, 1, 0x01, same)
    responder_reads = note_outcomes(k, DS_NOTE, lookahead, [back_note, fwd_note])
    initiator_reads = note_outcomes(k, DS_NOTE_REPLY, lookahead, [fwd_note, back_note])
    assert [r["outcome"] for r in responder_reads] == ["skip", "match at counter 1"]
    assert [r["outcome"] for r in initiator_reads] == ["skip", "match at counter 1"]
    v["VN-06"] = {"claim": "each direction has its own stream: a note on one never matches the "
                           "other's window",
                  "given": {"k_pairwise": hx(k), "counter": 1, "type": "01",
                            "body": hx(same),
                            "initiator_note": hx(fwd_note), "responder_note": hx(back_note),
                            "state": "both windows just opened, h = 0"},
                  "expect": {"responder_forward_window": {
                                 "responder_note": responder_reads[0]["outcome"],
                                 "initiator_note": responder_reads[1]["outcome"]},
                             "initiator_reply_window": {
                                 "initiator_note": initiator_reads[0]["outcome"],
                                 "responder_note": initiator_reads[1]["outcome"]}},
                  "wrong": {"one_label_responder_note": hx(note(DS_NOTE, k, 1, 0x01, same)),
                            "note": "one label for both directions: the responder's note at "
                                    "counter 1 is then byte-identical to the initiator's, "
                                    "since both use one key and the fixed nonce, and each "
                                    "party's own notes match its own window"}}

    reserved_note = note(DS_NOTE, k, 1, 0x00, b"")
    assert len(reserved_note) == NOTE_MIN_BYTES
    off_curve = bytes([0x02]) + b"\xff" * 32
    assert not is_point(off_curve) and not is_point(reply_pk[:32] + b"\x00")
    forward_cases = {"24_bytes": reserved_note[:-1],
                     "type_00": reserved_note,
                     "type_07": note(DS_NOTE, k, 2, 0x07, b"later"),
                     "reply_key_off_curve": note(DS_NOTE, k, 3, 0x02, off_curve),
                     "reply_key_32_bytes": note(DS_NOTE, k, 4, 0x02, reply_pk[:32])}
    reply_case = note(DS_NOTE_REPLY, k, 1, 0x02, reply_pk)
    read_forward = note_outcomes(k, DS_NOTE, lookahead, list(forward_cases.values()))
    read_reply = note_outcomes(k, DS_NOTE_REPLY, lookahead, [reply_case])
    assert [r["outcome"] for r in read_forward] == [
        "skip", "match at counter 1", "match at counter 2", "match at counter 3",
        "match at counter 4"], read_forward
    assert all(r.get("reply_key") is None for r in read_forward + read_reply)
    assert read_reply[0]["outcome"] == "match at counter 1"
    v["VN-07"] = {"claim": "a note shorter than 25 bytes is a skip; an unknown or reserved "
                           "type is matched and not acted on; and a reply-key note carries no "
                           "key if its body is not a valid compressed point or it is on the "
                           "reply stream",
                  "given": {"k_pairwise": hx(k), "state": "both windows just opened, h = 0",
                            "forward_notes_in_order": [{"name": name, "note": hx(n)}
                                                       for name, n in forward_cases.items()],
                            "reply_stream_note": hx(reply_case),
                            "reply_stream_note_is": "type 02 carrying V5-17's reply_pk, "
                                                    "sent by the responder",
                            "known_types": ["01", "02"]},
                  "expect": {"forward_window": dict(zip(forward_cases, read_forward)),
                             "reply_window": {"reply_stream_note": read_reply[0]},
                             "fields_are": "type_known: whether the type is one this ERC "
                                           "defines for acting on (01 or 02); reply_key: the "
                                           "key the note carries, or null"},
                  "wrong": {"note": "raising on a short note, which anyone can deliver; "
                                    "refusing to record an unknown type's counter, which "
                                    "leaves it in the window to be matched again; or taking a "
                                    "reply key from a malformed body or from the responder"}}

    # ----------------------------------------------------------------------------------
    # VD-01..VD-04 -- channel descriptors (ERC-DDDD), with V5-10's meta-address as the keys.
    # ----------------------------------------------------------------------------------
    r_suite, r_keys, r_blob = suite(3, PROFILE_SAP), keys_record(3, meta), delivery(3, MECHANISM_BLOB)
    given_order = [r_blob, r_keys, r_suite]
    d_full = descriptor(given_order)
    assert d_full == bytes([DESCRIPTOR_FORMAT]) + r_suite + r_keys + r_blob
    assert read_descriptor(d_full) == ("ok", [(RECORD_SUITE, bytes.fromhex("00030005")),
                                              (RECORD_KEYS, b"\x00\x03" + meta),
                                              (RECORD_DELIVERY, bytes.fromhex("00030001"))])
    c_full = hashlib.sha256(d_full).digest()
    uri_example = "https://example.org/pq-stealth/d1"
    entry_bare = descriptor_entry(d_full)
    entry_uri = descriptor_entry(d_full, uri_example)
    assert len(entry_bare) == ENTRY_HEADER_BYTES and entry_uri[ENTRY_HEADER_BYTES:] == uri_example.encode()
    little = r_suite[:1] + (4).to_bytes(2, "little") + r_suite[3:]
    v["VD-01"] = {"claim": "a descriptor is the format byte 01 and its records, each type || "
                           "u16be(length) || value, in increasing byte order; the entry is "
                           "00 || 01 || SHA256(descriptor) || uri",
                  "given": {"records_in_any_order": [
                                {"type": "DELIVERY", "source": 3, "mechanism": MECHANISM_BLOB},
                                {"type": "KEYS", "source": 3, "keys": hx(meta),
                                 "keys_are": "V5-10's meta-address"},
                                {"type": "SUITE", "source": 3, "profile": PROFILE_SAP}],
                            "uri": uri_example},
                  "expect": {"descriptor": hx(d_full), "descriptor_bytes": len(d_full),
                             "record_order": ["SUITE", "KEYS", "DELIVERY"],
                             "records": [hx(r_suite), hx(r_keys), hx(r_blob)],
                             "commitment": hx(c_full),
                             "entry_without_uri": hx(entry_bare),
                             "entry_without_uri_bytes": len(entry_bare),
                             "entry": hx(entry_uri), "entry_bytes": len(entry_uri)},
                  "wrong": {"records_as_given": hx(hashlib.sha256(
                                bytes([DESCRIPTOR_FORMAT]) + b"".join(given_order)).digest()),
                            "length_little_endian": hx(little),
                            "commitment_without_format_byte": hx(hashlib.sha256(
                                d_full[1:]).digest()),
                            "note": "each a different commitment or record for the same "
                                    "content: a reader refuses records out of order, so "
                                    "two recipients listing the same records must encode "
                                    "them one way, and the commitment covers the format "
                                    "byte"}}

    def entry_case(name: str, e: bytes) -> tuple[dict, dict]:
        return ({"name": name, "entry": hx(e)},
                {"name": name, **read_entry(e),
                 "list_reader_well_formed": entry_decision(e, 3)[0]})

    entry_cases = [entry_case(*c) for c in [
        ("list, 3", b"\x03"),
        ("list, 1 and 3", b"\x01\x03"),
        ("descriptor, no uri", entry_bare),
        ("descriptor, uri", entry_uri),
        ("descriptor, uri of 256 bytes", entry_bare + b"a" * MAX_URI_BYTES),
        ("descriptor, uri of 257 bytes", entry_bare + b"a" * (MAX_URI_BYTES + 1)),
        ("descriptor, uri with a space", entry_bare + b"a b"),
        ("descriptor, uri with 0x7f", entry_bare + b"a\x7f"),
        ("descriptor, uri with 0xe9", entry_bare + b"caf\xe9"),
        ("33 bytes", entry_bare[:33]),
        ("00 alone", b"\x00"),
        ("version 02", entry_bare[:1] + b"\x02" + entry_bare[2:]),
        ("empty", b""),
    ]]
    assert all(not f["list_reader_well_formed"] for _, f in entry_cases
               if f["name"].startswith("descriptor"))
    v["VD-02"] = {"claim": "an entry whose first byte is 00 is the descriptor form, 34 bytes "
                           "and a URI of at most 256 bytes in 0x21 to 0x7e, at version 01; "
                           "any other first byte is ERC-WWWW's list form; a reader of the "
                           "list form alone reads the descriptor form as malformed",
                  "given": {"entries": [c for c, _ in entry_cases],
                            "descriptor_is": "VD-01's"},
                  "expect": {"forms": [f for _, f in entry_cases],
                             "form_values": "list, descriptor, malformed or unsupported; a "
                                            "sender acts on malformed and unsupported as on "
                                            "no entry",
                             "list_reader_is": "ERC-WWWW Section 3's rule, as V5-09"},
                  "wrong": {"note": "reading a 00 entry as a list, which ERC-WWWW Section 3 "
                                    "forbids, or reading the URI as text in any encoding, "
                                    "which lets two readers see different URIs in one entry. "
                                    "A version this reader does not know is unsupported, not "
                                    "read as version 01"}}

    m_bytes = meta
    m_off = m_bytes[:1] + b"\xff" * 32 + m_bytes[33:]
    assert not is_point(m_off[:33])
    fmt = bytes([DESCRIPTOR_FORMAT])

    def cat(*rs: bytes) -> bytes:
        return fmt + b"".join(rs)

    desc_cases: list[tuple[str, bytes | dict]] = [
        ("VD-01's", d_full),
        ("no records", fmt),
        ("empty", b""),
        ("format 02", b"\x02"),
        ("truncated header", cat(r_suite, b"\x01\x00")),
        ("value overruns", cat(bytes.fromhex("01000500030005"))),
        ("out of order", cat(r_keys, r_suite)),
        ("repeated", cat(r_suite, r_suite)),
        ("SUITE of 5 bytes", cat(record(RECORD_SUITE, bytes.fromhex("0003000500")))),
        ("key source 0", cat(suite(0, PROFILE_SAP))),
        ("key source 5", cat(suite(5, PROFILE_SAP))),
        ("profile 0", cat(suite(3, 0))),
        ("mechanism 0", cat(delivery(3, 0))),
        ("unknown profile", cat(suite(3, 0x7f7f))),
        ("unknown mechanism", cat(delivery(3, 9))),
        ("ERC-8441 keys one byte short", cat(keys_record(3, m_bytes[1:]))),
        ("ERC-8441 keys off the curve", cat(keys_record(3, m_off))),
        ("keys empty", cat(keys_record(0x0100, b""))),
        ("keys of an unknown key source", cat(keys_record(0x0100, b"\xaa" * 40))),
        ("keys twice for one key source", cat(keys_record(0x0100, b"\xaa"),
                                              keys_record(0x0100, b"\xbb"))),
        ("type 04", cat(r_suite, record(0x04, b""))),
        ("type 00", cat(record(0x00, b""), r_suite)),
        ("type 80", cat(r_suite, record(0x80, b"\x01\x02\x03"))),
        ("16385 bytes", {"construction": "01, then one record of type 80 whose value is "
                                         "16381 zero bytes", "bytes": 16385}),
        ("16384 bytes", {"construction": "01, then one record of type 80 whose value is "
                                         "16380 zero bytes", "bytes": 16384}),
    ]

    def built(case: bytes | dict) -> bytes:
        if isinstance(case, bytes):
            return case
        return cat(record(0x80, bytes(case["bytes"] - 4)))

    desc_given, desc_expect = [], []
    for name, case in desc_cases:
        b = built(case)
        verdict, _ = read_descriptor(b)
        desc_given.append({"name": name, **({"descriptor": hx(b)} if isinstance(case, bytes)
                                            else case)})
        desc_expect.append({"name": name, "outcome": verdict})
    assert [e["outcome"] for e in desc_expect].count("unsupported") == 3
    v["VD-03"] = {"claim": "a reader refuses a descriptor that breaks a rule of Sections 3 "
                           "and 4 as malformed, and one of another format or with an unknown "
                           "type below 80 as unsupported; it skips an unknown type from 80, "
                           "an unknown profile or mechanism, and the keys of a key source it "
                           "does not implement",
                  "given": {"descriptors": desc_given,
                            "keys_are": "V5-10's meta-address, or that with its spending "
                                        "point's x set to ff..ff, which is off the curve"},
                  "expect": {"outcomes": desc_expect,
                             "outcome_values": "ok, malformed or unsupported; a sender acts "
                                               "on malformed and unsupported as on no entry, "
                                               "and an ok descriptor re-encodes to the same "
                                               "bytes"},
                  "wrong": {"note": "sorting or de-duplicating records rather than refusing "
                                    "them, which two senders may do differently; skipping an "
                                    "unknown type below 80, which a later version may use to "
                                    "change what other records mean; or refusing an unknown "
                                    "profile, which leaves every descriptor that adds one "
                                    "unreadable"}}

    d_suite = descriptor([r_suite])
    d_notes = descriptor([suite(3, PROFILE_NOTES), r_blob])
    d_extra = descriptor([r_suite, record(0x80, b"\x01")])
    d_broken = descriptor([suite(3, 0)])
    d_critical = descriptor([r_suite, record(0x04, b"")])
    entry_of = descriptor_entry
    scenarios = [
        ("list form, 3", b"\x03", []),
        ("SUITE(3, SAP) committed", entry_of(d_suite), [d_suite]),
        ("VD-01's, a wrong copy then the right one", entry_bare, [d_suite, d_full]),
        ("VD-01's, only a wrong copy", entry_bare, [d_suite]),
        ("VD-01's, no copy", entry_bare, []),
        ("notes and the blob form, no SAP", entry_of(d_notes), [d_notes]),
        ("a skippable record", entry_of(d_extra), [d_extra]),
        ("a malformed descriptor, committed", entry_of(d_broken), [d_broken]),
        ("an unsupported descriptor, committed", entry_of(d_critical), [d_critical]),
        ("entry version 02", entry_bare[:1] + b"\x02" + entry_bare[2:], [d_full]),
    ]
    decisions = [{"name": n, **sender_reads(e, cs)} for n, e, cs in scenarios]
    assert decisions[0] | {"name": "", "outcome": ""} == decisions[1] | {"name": "", "outcome": ""}
    assert decisions[2]["keys_from"] == "the descriptor" and decisions[2]["blob_form"]
    v["VD-04"] = {"claim": "a sender reads the list form as SUITE(b, 5) for each listed b, and "
                           "the descriptor form as the first copy whose SHA-256 is the "
                           "commitment; with no such copy, or a descriptor it refuses, it acts "
                           "as on no entry; it sends memos, notes or the blob form only as "
                           "SUITE and DELIVERY records allow, and opens to a KEYS record's "
                           "keys if there is one",
                  "given": {"scenarios": [{"name": n, "entry": hx(e),
                                           "copies": [hx(c) for c in cs]}
                                          for n, e, cs in scenarios],
                            "for": "channels of key source 3, ERC-8441's",
                            "descriptors_are": "VD-01's, and SUITE(3, 5) alone; SUITE(3, "
                                               "0100) with DELIVERY(3, 1); SUITE(3, 5) with a "
                                               "type-80 record; SUITE(3, 0); and SUITE(3, 5) "
                                               "with a type-04 record"},
                  "expect": {"decisions": decisions,
                             "list_form_3_reads_as": hx(d_suite),
                             "list_form_1_and_3_reads_as": hx(descriptor(
                                 [suite(1, PROFILE_SAP), r_suite]))},
                  "wrong": {"note": "using a copy without checking it against the "
                                    "commitment, which lets whoever serves it substitute the "
                                    "keys; falling back to a cached or other descriptor when "
                                    "no copy matches; or sending memos to a descriptor that "
                                    "lists notes alone, whose scanner does not scan for "
                                    "them"}}
    return v


# Sections 2 to 7 share one builder. Its rows depend on one another (V5-01 to V5-09, V5-17 to
# V5-19 and the VN rows start from V5-12's key, the VB rows from V5-14's opening, and the VD
# rows from V5-10's meta-address), and splitting them would split that dependency
# across builders. Each group emits only the rows the plan lists under it, and `main` runs each
# builder once.
BUILDERS = {"1": lambda t1: group_1(), "2": channel_rows, "3": channel_rows, "4": channel_rows,
            "5": channel_rows, "6": channel_rows, "7": channel_rows}


def canonical(row) -> str:
    """A row's canonical text, for comparing a fresh generation against a committed file.

    A FULL ROUND TRIP, not just a dump. `sort_keys` orders INTEGER keys numerically and the same
    keys, once parsed from JSON, are strings ordered lexicographically -- so `{0: .., 5: ..,
    16: ..}` dumps as 0, 5, 16 and its own parsed form dumps as 0, 16, 5. An offset map with
    integer keys, and that alone reported it stale against a byte-identical file: a false positive
    in a staleness gate, which is the kind that teaches a reader to ignore it. Tuples are the same
    story in a different key -- a builder returning one dumps an array and reads back a list.

    **Hoisted out of `main`** so it can be tested directly. As a closure the only way to
    reach it is through the CLI, and a mutation removing the round trip would then survive
    the whole suite: nothing in the tree *emits* an integer key or a tuple by a path the
    self-test exercises, so the guard could not be shown to do anything. A guard that cannot
    be made to fail is a comment.
    """
    return json.dumps(json.loads(json.dumps(row)), sort_keys=True)


def main(argv: list[str]) -> int:
    args = argv[1:]
    out_dir = "vectors"
    # `--check` regenerates into memory and compares against what is committed, writing
    # nothing. A gate that
    # needs write access is a gate an independent reviewer cannot run.
    check_only = "--check" in args
    if check_only:
        args.remove("--check")
    if "--out" in args:
        k = args.index("--out")
        if k + 1 >= len(args):
            print("usage error: --out needs a value", file=sys.stderr)
            return 2
        out_dir = args[k + 1]
        del args[k:k + 2]
    bad = [a for a in args if a.startswith("-")]
    if bad or len(args) > 1:
        print(f"usage error: unexpected argument(s) {bad or args[1:]}", file=sys.stderr)
        print(__doc__, file=sys.stderr)
        return 2
    root = Path(args[0] if args else ".").resolve()
    if not (root / PLAN).is_file():
        print(f"usage error: no plan at {root / PLAN}", file=sys.stderr)
        return 2
    if not (root / TIER1).is_file():
        print(f"usage error: no vendored ACVP file at {root / TIER1}. Tier 1 is NIST's and "
              f"this generator does not compute it.", file=sys.stderr)
        return 2
    if not (root / TIER1_AEAD).is_file():
        print(f"usage error: no vendored RFC 8452 file at {root / TIER1_AEAD}. The note rows' "
              f"AEAD is checked against it on every run.", file=sys.stderr)
        return 2

    rows = plan_rows(root)
    plan_groups = set(rows)
    supported_groups = set(GROUPS)
    if plan_groups != supported_groups:
        missing_groups = sorted(supported_groups - plan_groups)
        unsupported_groups = sorted(plan_groups - supported_groups)
        if missing_groups:
            print(f"FAIL: plan is missing supported section(s): "
                  f"{', '.join("Section" + group for group in missing_groups)}",
                  file=sys.stderr)
        if unsupported_groups:
            print(f"FAIL: plan contains unsupported section(s): "
                  f"{', '.join("Section" + group for group in unsupported_groups)}",
                  file=sys.stderr)
        return 1
    repeated = repeated_ids(rows)
    if repeated:
        print("FAIL: PLAN lists the same id more than once in a section:", file=sys.stderr)
        for line in repeated:
            print(f"  {line}", file=sys.stderr)
        return 1
    shared = ids_in_several_sections(rows)
    if shared:
        print("FAIL: PLAN lists the same id in more than one section:", file=sys.stderr)
        for line in shared:
            print(f"  {line}", file=sys.stderr)
        return 1
    t1 = tier1(root)
    aead = json.loads((root / TIER1_AEAD).read_text(encoding="utf-8"))

    # The AEAD's acceptance test, on every invocation, as for ML-KEM below. tools/gcmsiv.py is
    # written here, so RFC 8452's own vectors are its only oracle, and the note rows are built
    # on it.
    checks, disagreements = aead_selftest(aead)
    print(f"AEAD: tools/gcmsiv.py, acceptance test against the vendored RFC 8452 file -- "
          f"{checks - len(disagreements)} matched, {len(disagreements)} differed")
    if checks == 0 or disagreements:
        for d in disagreements:
            print(f"  {d}", file=sys.stderr)
        print("\nFAIL: the AEAD disagrees with RFC 8452, or the vendored file has no "
              "vectors. Every note row would be built on it.", file=sys.stderr)
        return 1

    # The ML-KEM library's acceptance test, run on EVERY invocation rather than once by hand.
    # It is not trusted because it is popular; it is trusted for exactly the NIST tuples it
    # reproduces, and a disagreement is a hard failure because every KEM-bearing row below
    # would otherwise be built on it silently. The shipped rows use vendored ACVP values, so
    # an absent optional implementation does not reduce generator coverage.
    if vp.have_kem():
        disagreements = vp.acvp_selftest(t1)
        checks = (len(t1.get("keygen", []))
                  + 2 * len(t1.get("encapsulation", []))
                  + len(t1.get("decapsulation", [])))
        rejections = sum(1 for c in t1.get("decapsulation", [])
                         if c.get("reason") == "modified ciphertext")
        print(f"ML-KEM: kyber-py, acceptance test against the vendored NIST ACVP file -- "
              f"{checks - len(disagreements)} matched, {len(disagreements)} differed "
              f"({rejections} of them IMPLICIT-REJECTION cases)")
        # A count of zero rejection cases means the file lost them, and the oracle would then
        # be silently weakened: strong on keygen and encapsulation, blind on the
        # path V5-15 is emitted through.
        if rejections == 0:
            print("\nFAIL: the vendored ACVP file carries no `modified ciphertext` "
                  "decapsulation case, so implicit rejection -- the property ERC-KKKK Section 6's "
                  "opening rule rests on -- has no external witness.",
                  file=sys.stderr)
            return 1
        if disagreements:
            for d in disagreements:
                print(f"  {d}", file=sys.stderr)
            print("\nFAIL: the ML-KEM implementation disagrees with NIST. Every row below "
                  "would be built on it.", file=sys.stderr)
            return 1
    else:
        print("ML-KEM: absent (kyber-py not installed) -- optional ACVP implementation "
              "cross-check not run; all rows still build from vendored NIST values")

    dest = root / out_dir
    dest.mkdir(parents=True, exist_ok=True)

    emitted = 0
    manifest: dict[str, dict] = {}
    missing: list[str] = []
    skipped_rows: list[str] = []
    stale: list[str] = []
    print(f"groups: {', '.join("Section" + g for g in GROUPS)}")
    # Keyed by builder, so a builder shared by several groups runs once.
    built_by: dict = {}
    for g in GROUPS:
        want = rows.get(g)
        if want is None:
            print(f"  Section{g}: the plan has no group for it", file=sys.stderr)
            return 1
        builder = BUILDERS.get(g)
        if builder not in built_by:
            built_by[builder] = builder(t1) if builder else {}
        built = built_by[builder]
        # `slots` are the rows that are fixtures. Reporting a withdrawn or reserved row as
        # missing would demand a fixture for a requirement that no longer exists; emitting
        # one would resurrect it.
        slots = [rid for rid, cell in want if not not_a_fixture(cell)]
        skipped_rows.extend(f"Section{g} {rid}" for rid, cell in want if not_a_fixture(cell))
        body: dict[str, dict] = {}
        for rid in slots:
            if rid in built:
                body[rid] = built[rid]
                emitted += 1
            else:
                missing.append(f"Section{g} {rid}")
        # The plan is the authority on the row set, so a slot the plan lists and this file does
        # not build is a FINDING rather than a silent omission -- which is the whole reason the
        # ids are read off the plan instead of written here.
        f = dest / f"section-{g.replace('.', '_')}.json"
        blob = (json.dumps({"section": f"Section{g}", "vectors": body},
                           indent=2) + "\n").encode("utf-8")
        if check_only:
            if not f.is_file():
                stale.append(f"{f.name}: absent")
                print(f"  Section{g}: {f.name} ABSENT")
                continue
            try:
                committed_file = json.loads(f.read_text(encoding="utf-8"))
            except json.JSONDecodeError as e:
                stale.append(f"{f.name}: not valid JSON ({e})")
                print(f"  Section{g}: {f.name} UNREADABLE")
                continue
            if not isinstance(committed_file, dict):
                stale.append(f"{f.name}: top level is not an object")
                print(f"  Section{g}: {f.name} UNREADABLE")
                continue
            committed = committed_file.get("vectors", {})
            if not isinstance(committed, dict):
                committed = {}
            # Compared through `json.dumps`, NOT as Python objects. A tuple in a row
            # serialises to a JSON array and parses back as a list, so `dict != dict` on a
            # freshly built row against a parsed one reports a difference that does not
            # exist in the file — a row reads as stale in a tree whose committed file is
            # byte-identical to a fresh generation. A false positive in a staleness gate
            # is the kind that teaches a reader to ignore it.
            norm = canonical

            diff = 0
            want_section = f"Section{g}"
            got_section = committed_file.get("section")
            if got_section != want_section:
                stale.append(
                    f"{f.name}: section is {got_section!r}, expected {want_section!r}"
                )
                diff += 1
            for rid, fresh_row in body.items():
                if rid not in committed:
                    stale.append(f"{f.name}: {rid} is missing from the committed file")
                    diff += 1
                elif norm(committed[rid]) != norm(fresh_row):
                    stale.append(f"{f.name}: {rid} differs from a fresh generation")
                    diff += 1
            for rid in committed:
                if rid not in body:
                    stale.append(f"{f.name}: {rid} is committed and the plan no longer lists "
                                 f"it as a fixture -- deleted, withdrawn or "
                                 f"reserved")
                    diff += 1
            state = "STALE" if diff else "current"
            print(f"  Section{g}: {len(body)}/{len(slots)} slot(s), {f.name} {state}")
        else:
            f.write_bytes(blob)
            print(f"  Section{g}: {len(body)}/{len(slots)} slot(s) written to {f.name}")
        entry = {"sha256": hashlib.sha256(blob).hexdigest(),
                 "rows_in_plan": len(want), "rows_present": len(body)}
        # Only stated when nonzero, so a group with no such rows keeps its exact committed
        # bytes.
        if len(want) != len(slots):
            entry["rows_withdrawn_or_reserved"] = len(want) - len(slots)
        manifest[f.name] = entry

    # THE MANIFEST IS REPLACED, NOT MERGED, and that is a change from when this generator
    # ran one wave at a time. Then, a run rebuilt part of the set and had to carry the rest
    # of the committed manifest over or it would name fewer files than ship. Now every run
    # builds every group, so a carried-over entry can only be one thing: a file that has
    # stopped shipping, still named. That is not hypothetical -- entries for two files from
    # an earlier layout outlived both files, and `--check` passed anyway, because it verifies
    # the files that are present rather than the names that are listed.
    # Sorted by file name so the byte order does not depend on iteration order.
    mf = dest / "manifest.json"
    merged: dict[str, dict] = dict(manifest)
    # The runner is named CONDITIONALLY, because this manifest ships into trees that do not
    # carry one: a single-scheme export drops the conformance crate, and a `_what` naming it
    # unconditionally would point a reader at a package their tree does not contain. What is
    # true in every tree is the generator's own `--check`.
    man = (json.dumps({"_what": "sha256 per emitted file. the conformance runner verifies "
                                "these where a tree carries one, and `gen_vectors.py --check` "
                                "re-derives every rebuildable row from the specification "
                                "either way -- fixture/manifest CONSISTENCY, not adversarial "
                                "integrity: this manifest lives in the same tree as the "
                                "fixtures, so an editor who changes a fixture can rehash it "
                                "here in the same commit. What it catches is the accidental "
                                "or incomplete edit. Protection against deliberate oracle "
                                "replacement comes from provenance -- the committed "
                                "generator, the blinded re-derivation, the NIST-oracled "
                                "rows.",
                       "tier1_source": {**t1["sources"],
                                        "RFC-8452-AEAD_AES_256_GCM_SIV": aead["sources"][0]},
                       "files": dict(sorted(merged.items()))}, indent=2)
           + "\n").encode("utf-8")
    if check_only:
        if not mf.is_file():
            stale.append("manifest.json: absent")
        elif mf.read_bytes() != man:
            stale.append("manifest.json: differs from a fresh generation")
    else:
        mf.write_bytes(man)

    print(f"\n{emitted} vector(s) emitted")
    if skipped_rows:
        # Named, not just counted: a silently narrowed row set reads as full coverage.
        print(f"{len(skipped_rows)} plan row(s) withdrawn or reserved, not a generator's to "
              f"emit: {', '.join(skipped_rows)}")
    if missing:
        print(f"\nFAIL: {len(missing)} row(s) in the plan that this generator does not build, "
              f"and silence about a row the author will look for is the one outcome worse than "
              f"an absent vector:")
        for m in missing:
            print(f"  {m}")
        return 1
    if stale:
        print(f"\nFAIL: {len(stale)} committed row(s) or file(s) are not what the generator "
              f"produces:")
        for t in stale:
            print(f"  {t}")
        print(f"\nRegenerate with `python3 tools/gen_vectors.py` and commit the "
              "result.")
        return 1
    print("OK: every supported plan row was emitted"
          + (", and every committed file matches a fresh generation" if check_only else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
