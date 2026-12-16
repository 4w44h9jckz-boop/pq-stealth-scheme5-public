#!/usr/bin/env python3
"""Self-test for the conformance-vector generator and its primitives.

**The cases must not be the generator's own output.** A self-test that runs the generator and
compares against what it produced proves only that it is deterministic, which is the exact
failure the standalone property exists to prevent one level up. So the primitives are checked
against values published outside this repository, the structural rules are checked by feeding
the generator a tree that breaks them, and the KEM values are checked to trace back to the
vendored NIST file rather than to anything computed here.

Exit 0 clean, 1 on any failure.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
TOOL = TOOLS / "gen_vectors.py"
sys.path.insert(0, str(TOOLS))

import gcmsiv  # noqa: E402
import vecprim as vp  # noqa: E402

FAILED: list[str] = []


def case(name: str, got, want) -> None:
    if got == want:
        print(f"  ok    {name}")
    else:
        print(f"  FAIL  {name}\n          want: {want!r}\n          got:  {got!r}")
        FAILED.append(name)


def tree(plan: str, tier1: dict | None = "keep", aead: dict | None = "keep") -> Path:
    """A synthetic root. `tier1=None` omits ACVP, `aead=None` the RFC 8452 file."""
    tmp = Path(tempfile.mkdtemp())
    (tmp / "vectors" / "tier1").mkdir(parents=True)
    (tmp / "vectors" / "PLAN.md").write_text(plan, encoding="utf-8")
    aead_path = "vectors/tier1/aes-256-gcm-siv-rfc8452.json"
    if aead == "keep":
        (tmp / aead_path).write_text((ROOT / aead_path).read_text(encoding="utf-8"),
                                     encoding="utf-8")
    elif aead is not None:
        (tmp / aead_path).write_text(json.dumps(aead), encoding="utf-8")
    if tier1 == "keep":
        real = ROOT / "vectors/tier1/ml-kem-1024-acvp.json"
        (tmp / "vectors/tier1/ml-kem-1024-acvp.json").write_text(
            real.read_text(encoding="utf-8"), encoding="utf-8")
    elif tier1 is not None:
        (tmp / "vectors/tier1/ml-kem-1024-acvp.json").write_text(
            json.dumps(tier1), encoding="utf-8")
    return tmp


def run(root: Path, *extra: str) -> tuple[int, str]:
    r = subprocess.run([sys.executable, str(TOOL), *extra, str(root)],
                       capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


HDR = "| id | claim | given | expect | wrong |\n|---|---|---|---|---|\n"

# Every supported section, empty: a plan must name all of them, so a case about one section
# starts from this and fills that one in.
EMPTY = {"1": [], "2": [], "3": [], "4": [], "5": [], "6": [], "7": []}


def only(**groups: list[str]) -> dict[str, list[str]]:
    """EMPTY with the given sections filled in, in EMPTY's order."""
    return {**EMPTY, **groups}


def pin_section_1() -> None:
    """§1 against `vectors/section-1.json`, including the range check's failures."""
    v1 = json.loads((ROOT / "vectors/section-1.json").read_text(encoding="utf-8"))["vectors"]

    v = v1["V1-01"]
    base, scalar = vp.h_of_ss(bytes.fromhex(v["given"]["ss"]))
    case("V1-01 offset digest", base.hex(), v["expect"]["base"])
    case("V1-01 offset", f"{scalar:064x}", v["expect"]["offset"])

    v = v1["V1-02"]
    base = bytes.fromhex(v["given"]["base"])
    case("V1-02 big-endian scalar",
         f"{vp.offset_scalar(base):064x}",
         v["expect"]["offset_big_endian"])
    case("V1-02 is not little-endian",
         f"{int.from_bytes(base, 'little') % vp.N:064x}" ==
         v["expect"]["offset_big_endian"], False)

    for rid in ("V1-03", "V1-04"):
        v = v1[rid]
        try:
            vp.offset_scalar(bytes.fromhex(v["given"]["base"]))
            outcome = "accepted"
        except ValueError:
            outcome = "fail"
        case(f"{rid} outcome", outcome, v["expect"]["outcome"])

    v = v1["V1-05"]
    scalar = vp.offset_scalar(bytes.fromhex(v["given"]["base"]))
    case("V1-05 offset", f"{scalar:064x}", v["expect"]["offset"])
    case("V1-06 is withdrawn", "V1-06" in v1, False)

    v = v1["V1-07"]
    tag = vp.view_tag(bytes.fromhex(v["given"]["ss"]))
    case("V1-07 view tag", tag.hex(), v["expect"]["view_tag"])


def plan_of(**groups: list[str]) -> str:
    out = ["# plan\n"]
    for n, (sec, ids) in enumerate(groups.items(), 2):
        sec = sec.replace("_", ".").lstrip(".")
        out.append(f"\n## {n}. Section{sec} — a group\n\n" + HDR)
        for i in ids:
            out.append(f"| {i} | c | g | e | w |\n")
    return "".join(out)


def main() -> int:
    print("gen_vectors self-test")

    print("\nthe primitives, against values published outside this repository")
    case("keccak256(b'')", vp.keccak256(b"").hex(),
         "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    case("keccak256(b'abc')", vp.keccak256(b"abc").hex(),
         "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
    # The one-byte difference that makes SHA3-256 the wrong function for an address.
    case("keccak256 is not sha3_256",
         vp.keccak256(b"") == hashlib.sha3_256(b"").digest(), False)
    case("2G.x", hex(vp.mul(2)[0]),
         "0xc6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5")
    case("nG is the point at infinity", vp.mul(vp.N), None)
    case("(n-1)G + G is the point at infinity", vp.add(vp.mul(vp.N - 1), vp.G), None)
    case("address_of(G)", "0x" + vp.address_of(vp.G).hex(),
         "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")
    case("its EIP-55 form", vp.eip55(vp.address_of(vp.G)),
         "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf")

    print("\nthe curve's rejections, which ERC-8441 §2.2 turns on")
    g = vp.encode_compressed(vp.G)
    for tag, why in ((0x04, "uncompressed tag"), (0x05, "SEC1 compact"), (0x01, "nonsense")):
        try:
            vp.decode_compressed(bytes([tag]) + g[1:])
            case(f"a {why} tag is rejected", "accepted", "rejected")
        except ValueError:
            case(f"a {why} tag is rejected", "rejected", "rejected")
    try:
        vp.decode_compressed(b"\x02" + b"\xff" * 32)
        case("a right-length non-point is rejected", "accepted", "rejected")
    except ValueError:
        case("a right-length non-point is rejected", "rejected", "rejected")
    # ECDH must commute, which is the property the vectors depend on and no known-answer
    # table covers for arbitrary keys.
    a, b = 7, 11
    case("ECDH commutes", vp.mul(a, vp.mul(b)), vp.mul(b, vp.mul(a)))
    pin_section_1()

    print("\nthe AEAD, against FIPS 197 and every RFC 8452 AEAD_AES_256_GCM_SIV vector")
    # FIPS 197 Appendix C.3, AES-256.
    case("AES-256 FIPS 197 C.3",
         gcmsiv.encrypt_block(gcmsiv.expand_key(bytes(range(32))),
                              bytes.fromhex("00112233445566778899aabbccddeeff")).hex(),
         "8ea2b7ca516745bfeafc49904b496089")
    rfc = json.loads((ROOT / "vectors/tier1/aes-256-gcm-siv-rfc8452.json").read_text())
    rfc_cases = rfc["aes_256_gcm_siv"]
    case("the vendored file holds C.2's 24 vectors and C.3's 2",
         [sum(c["section"] == x for c in rfc_cases) for x in ("C.2", "C.3")], [24, 2])
    seal_ok = keys_ok = open_ok = polyval_ok = refused = 0
    for c in rfc_cases:
        key, nonce, aad, pt = (bytes.fromhex(c[f]) for f in ("key", "nonce", "aad", "plaintext"))
        result = bytes.fromhex(c["result"])
        auth, enc = gcmsiv.derive_keys(key, nonce)
        keys_ok += (auth.hex(), enc.hex()) == (c["auth_key"], c["enc_key"])
        # POLYVAL's input per RFC 8452 Section 4: padded AAD, padded plaintext, length block.
        lengths = (8 * len(aad)).to_bytes(8, "little") + (8 * len(pt)).to_bytes(8, "little")
        pad = lambda b: b + bytes(-len(b) % 16)  # noqa: E731
        polyval_ok += gcmsiv.polyval(auth, pad(aad) + pad(pt) + lengths).hex() == \
            c["polyval_result"]
        seal_ok += gcmsiv.seal(key, nonce, pt, aad) == result
        open_ok += gcmsiv.open_(key, nonce, result, aad) == pt
        refused += gcmsiv.open_(key, nonce, result[:-1] + bytes([result[-1] ^ 0x80]), aad) is None
    n = len(rfc_cases)
    case("derived keys", keys_ok, n)
    case("POLYVAL", polyval_ok, n)
    case("Seal", seal_ok, n)
    case("Open", open_ok, n)
    case("Open refuses an altered tag", refused, n)

    print("\nthe row list comes from the plan, not from the generator")
    rc, out = run(tree(plan_of(**only(**{"1": ["V1-01"]}))))
    case("a plan naming one §1 row emits one", "Section1: 1/1 slot(s)" in out, True)
    rc, out = run(tree(plan_of(**only(**{"1": ["V1-01", "V1-01"]}))))
    case("a plan listing the same id twice exits 1", rc, 1)
    case("and names the id and the count",
         "Section1 V1-01 (2 times)" in out and "more than once" in out, True)
    # A row the plan lists and the builder does not build must FAIL, not be skipped.
    rc, out = run(tree(plan_of(**only(**{"1": ["V1-01", "V1-99"]}))))
    case("a plan row the generator cannot build exits 1", rc, 1)
    case("and it is named", "Section1 V1-99" in out, True)
    case("and the message says silence is the worse outcome",
         "silence about a row" in out, True)

    print("\nthe supported group set is fail-closed")
    import gen_vectors as gv  # noqa: E402  -- always present; it is the tool under test
    case("the generator supports exactly the shipped sections", gv.GROUPS,
         ("1", "2", "3", "4", "5", "6", "7"))
    rc, out = run(tree(plan_of(**{"1": ["V1-01"]})))
    case("a missing supported section exits 1", rc, 1)
    case("and names the missing section", "missing supported section(s): Section2" in out, True)
    rc, out = run(tree(plan_of(**only(**{"1": ["V1-01"], "9": []}))))
    case("an unsupported section exits 1", rc, 1)
    case("and names the unsupported section", "unsupported section(s): Section9" in out, True)

    print("\nthe V5 ids are shared by three files, and each id ships in one")
    rc, out = run(tree(plan_of(**only(**{"3": ["V5-01"], "4": ["V5-01"]}))))
    case("an id listed in two sections exits 1", rc, 1)
    case("and names the id and both sections",
         "V5-01 (Section3, Section4)" in out and "more than one section" in out, True)
    root = tree(plan_of(**only(**{"2": ["V5-02"], "3": ["V5-01"], "4": ["V5-12"]})))
    rc, out = run(root)
    case("one builder serving three sections runs", rc, 0)
    case("and each section's file holds only the rows the plan lists under it",
         [sorted(json.loads((root / f"vectors/section-{g}.json").read_text())["vectors"])
          for g in ("2", "3", "4")],
         [["V5-02"], ["V5-01"], ["V5-12"]])

    print("\na withdrawn or reserved plan row is neither emitted nor missing")
    # Group §1 is rendered LAST so the appended rows belong to it -- plan_of emits groups
    # in keyword order and a row line joins the group above it.
    plan = plan_of(**{"2": [], "3": [], "4": [], "5": [], "6": [], "7": [], "1": ["V1-01"]})
    plan += "| V1-90 | ~~a struck-through claim~~ | — | — | **WITHDRAWN.** |\n"
    plan += "| V1-91 | **no vector — deliberately.** a reserved slot | — | — | a vector |\n"
    root = tree(plan)
    rc, out = run(root)
    case("the run succeeds", rc, 0)
    case("both are named as skipped", "Section1 V1-90" in out and "Section1 V1-91" in out, True)
    case("and the print says whose they are not",
         "not a generator's to emit" in out, True)
    body = json.loads((root / "vectors/section-1.json").read_text())["vectors"]
    case("neither is in the emitted file",
         [k for k in ("V1-90", "V1-91") if k in body], [])
    # The rule is claim-cell-scoped and case-sensitive: a LIVE row whose failure column
    # mentions "the withdrawn rule" must still be built -- the false positive that scoping
    # exists to prevent. V1-92 is live, unbuilt, and must therefore FAIL the run as missing.
    plan = plan_of(**{"2": [], "3": [], "4": [], "5": [], "6": [], "7": [], "1": ["V1-01"]})
    plan += "| V1-92 | a live claim | g | e | the withdrawn rule does not apply |\n"
    rc, out = run(tree(plan))
    case("a live row mentioning 'withdrawn' in its failure column is NOT skipped",
         rc == 1 and "Section1 V1-92" in out, True)

    print("\nthe manifest is replaced, not merged")
    # This case is INVERTED from what it asserted while the generator ran one wave at a time.
    # A partial run had to carry the rest of the committed manifest over; a total run must
    # not, because the only thing a carried entry can be is a file that stopped shipping.
    # That is not hypothetical: entries for two files from an earlier layout outlived both
    # files in the committed manifest, and `--check` passed, because it verifies files that
    # are present rather than names that are listed.
    root = tree(plan_of(**only(**{"1": ["V1-01"]})))
    foreign = {"_what": "x", "tier1_source": [],
               "files": {"section-99.json": {"sha256": "f" * 64, "rows_in_plan": 1,
                                             "rows_present": 1}}}
    (root / "vectors/manifest.json").write_text(json.dumps(foreign), encoding="utf-8")
    rc, out = run(root)
    man = json.loads((root / "vectors/manifest.json").read_text())
    case("an entry for a file that no longer ships does NOT survive",
         "section-99.json" in man["files"], False)
    case("and this run's entries are written", "section-1.json" in man["files"], True)
    case("and the files are ordered by name", list(man["files"]), sorted(man["files"]))

    print("\nthe vendored NIST file is required, never substituted")
    rc, out = run(tree(plan_of(**only(**{"1": ["V1-01"]})), tier1=None))
    case("a missing tier-1 file exits 2", rc, 2)
    case("and says tier 1 is NIST's", "does not compute it" in out, True)

    print("\nthe vendored RFC 8452 file is required, and gates the run")
    rc, out = run(tree(plan_of(**only(**{"1": ["V1-01"]})), aead=None))
    case("a missing RFC 8452 file exits 2", rc, 2)
    case("and names it", "no vendored RFC 8452 file" in out, True)
    altered = json.loads((ROOT / "vectors/tier1/aes-256-gcm-siv-rfc8452.json").read_text())
    altered["aes_256_gcm_siv"][3]["result"] = "00" + altered["aes_256_gcm_siv"][3]["result"][2:]
    rc, out = run(tree(plan_of(**only(**{"1": ["V1-01"]})), aead=altered))
    case("an RFC vector the AEAD disagrees with exits 1", rc, 1)
    case("and names the case", "C.2 case 3: Seal" in out, True)
    rc, out = run(tree(plan_of(**only(**{"1": ["V1-01"]})),
                       aead={**altered, "aes_256_gcm_siv": []}))
    case("an RFC file with no vectors exits 1", rc, 1)

    print("\nthe notes' VN ids parse, and ship in Section5 alone")
    root = tree(plan_of(**only(**{"5": ["VN-02", "VN-05"]})))
    rc, out = run(root)
    case("a plan with VN rows runs", rc, 0)
    case("and Section5's file holds them",
         sorted(json.loads((root / "vectors/section-5.json").read_text())["vectors"]),
         ["VN-02", "VN-05"])
    rc, out = run(tree(plan_of(**only(**{"2": ["VN-01"], "5": ["VN-01"]}))))
    case("a VN id listed in two sections exits 1", rc, 1)

    print("\nthe blob layout, against EIP-4844's published constants")
    # EIP-4844's BLS_MODULUS in decimal, as the EIP prints it, and its version byte.
    case("BLS_MODULUS", gv.BLS_MODULUS,
         52435875175126190479447740508185965837690552500527637822603658699938581184513)
    case("VERSIONED_HASH_VERSION_KZG", gv.VERSIONED_HASH_VERSION_KZG, 0x01)
    case("FIELD_ELEMENTS_PER_BLOB and BYTES_PER_BLOB",
         (gv.FIELD_ELEMENTS_PER_BLOB, gv.BYTES_PER_BLOB), (4096, 131072))
    case("a ciphertext spans 51 field elements, from 0 to 4045",
         (gv.field_elements_per_ct(), gv.max_index()), (51, 4045))
    ct = bytes((7 * i + 1) % 256 for i in range(gv.CT_BYTES))
    blob = bytearray(b"\xff" * gv.BYTES_PER_BLOB)
    gv.place(blob, 4045, ct)
    case("place then ct_at round-trips at the last index", gv.ct_at(bytes(blob), 4045), ct)
    case("and every field element it wrote starts with a zero byte",
         all(blob[32 * j] == 0 for j in range(4045, 4096)), True)
    case("and leaves the field elements before it alone", blob[32 * 4045 - 1], 0xff)
    blob[32 * 4045] = 0x01
    case("ct_at ignores byte 0", gv.ct_at(bytes(blob), 4045), ct)
    form = vp.encode_compressed(vp.G) + b"\x01" + bytes(31) + (4045).to_bytes(2, "big")
    case("a 67-byte field under schemeId 3 is the blob form",
         gv.blob_form_of(3, form, b"\x00"), {"form": "blob form", "index": 4045})
    case("and under schemeId 5 it is not",
         gv.blob_form_of(5, form, b"\x00"), {"form": "skip"})
    case("index 4046 is a skip",
         gv.blob_form_of(3, form[:65] + (4046).to_bytes(2, "big"), b"\x00"),
         {"form": "skip"})

    print("\nthe blob rows' VB ids parse, and ship in Section6 alone")
    root = tree(plan_of(**only(**{"6": ["VB-01", "VB-05"]})))
    rc, out = run(root)
    case("a plan with VB rows runs", rc, 0)
    case("and Section6's file holds them",
         sorted(json.loads((root / "vectors/section-6.json").read_text())["vectors"]),
         ["VB-01", "VB-05"])
    rc, out = run(tree(plan_of(**only(**{"4": ["VB-01"], "6": ["VB-01"]}))))
    case("a VB id listed in two sections exits 1", rc, 1)

    print("\nthe descriptor, entry and sender, from ERC-DDDD's prose")
    case("the constants",
         (gv.ENTRY_MARKER, gv.ENTRY_VERSION, gv.ENTRY_HEADER_BYTES, gv.MAX_URI_BYTES,
          gv.DESCRIPTOR_FORMAT, gv.MAX_DESCRIPTOR_BYTES, gv.FIRST_SKIPPABLE),
         (0x00, 0x01, 34, 256, 0x01, 16384, 0x80))
    case("a record is type, u16be length, value",
         gv.suite(3, 5), bytes.fromhex("01000400030005"))
    d = gv.descriptor([gv.delivery(3, 1), gv.suite(3, 5)])
    case("records are sorted by their encoding", d.hex(), "01" + "01000400030005" + "03000400030001")
    case("and read back", gv.read_descriptor(d),
         ("ok", [(1, bytes.fromhex("00030005")), (3, bytes.fromhex("00030001"))]))
    case("records out of order are malformed",
         gv.read_descriptor(b"\x01" + gv.delivery(3, 1) + gv.suite(3, 5))[0], "malformed")
    case("an unknown type below 80 is unsupported",
         gv.read_descriptor(b"\x01" + gv.record(0x7f, b""))[0], "unsupported")
    case("and one from 80 is skipped", gv.read_descriptor(b"\x01" + gv.record(0x80, b""))[0],
         "ok")
    e = gv.descriptor_entry(d, "x")
    case("the entry is 00 01, the commitment and the uri",
         (e[:2], e[2:34], e[34:]), (b"\x00\x01", hashlib.sha256(d).digest(), b"x"))
    case("and reads back as the descriptor form", gv.read_entry(e)["form"], "descriptor")
    case("a list reads as the list form", gv.read_entry(b"\x01\x03"),
         {"form": "list", "bases": [1, 3]})
    case("the sender reads the committed copy alone",
         [gv.sender_reads(e, cs)["outcome"] for cs in ([d], [d[:-1]], [])],
         ["descriptor form", "not committed: as if no entry", "not committed: as if no entry"])
    case("and the blob form only where a DELIVERY record allows it",
         gv.sender_reads(e, [d])["blob_form"], True)

    print("\nthe descriptor rows' VD ids parse, and ship in Section7 alone")
    root = tree(plan_of(**only(**{"7": ["VD-01", "VD-04"]})))
    rc, out = run(root)
    case("a plan with VD rows runs", rc, 0)
    case("and Section7's file holds them",
         sorted(json.loads((root / "vectors/section-7.json").read_text())["vectors"]),
         ["VD-01", "VD-04"])
    rc, out = run(tree(plan_of(**only(**{"2": ["VD-01"], "7": ["VD-01"]}))))
    case("a VD id listed in two sections exits 1", rc, 1)

    print("\nevery KEM value traces to the vendored file")
    root = tree(plan_of(**only(**{"2": ["V5-05"],
                                  "4": ["V5-10", "V5-12", "V5-12a", "V5-13", "V5-14", "V5-15",
                                        "V5-16"],
                                  "6": ["VB-01", "VB-02", "VB-03", "VB-04", "VB-05"],
                                  "7": ["VD-01", "VD-03", "VD-04"]})))
    run(root)
    acvp = json.loads((root / "vectors/tier1/ml-kem-1024-acvp.json").read_text())
    known = {x["ek"] for x in acvp["keygen"]}
    known |= {x[k] for x in acvp["encapsulation"] for k in ("ek", "m", "c", "k")}
    known |= {x[k] for x in acvp["decapsulation"] for k in ("c", "k")}
    # FIPS 203's expanded dk carries ek at [1536:3104]; V5-14 and V5-15 take it from there.
    known |= {x["dk"][2 * 1536:2 * 3104] for x in acvp["decapsulation"]}
    known |= {x["ek"] for x in acvp["encapsulation_key_check"]}
    body = {**json.loads((root / "vectors/section-2.json").read_text())["vectors"],
            **json.loads((root / "vectors/section-4.json").read_text())["vectors"],
            **json.loads((root / "vectors/section-6.json").read_text())["vectors"]}
    descriptors = json.loads((root / "vectors/section-7.json").read_text())["vectors"]
    # V5-15 must reach the tag check rather than skip on a malformed wire shape.
    v15 = body["V5-15"]
    ann15 = v15["given"]["opening"]
    field15 = bytes.fromhex(ann15["ephemeralPubKey"])
    case("V5-15 uses ERC-8441's 1601-byte ephemeralPubKey", len(field15), 1601)
    case("V5-15's opening is announced under schemeId 3", ann15["schemeId"], 3)
    dc15 = next(x for x in acvp["decapsulation"]
                if x["tcId"] == v15["given"]["acvp_decapsulation_tcId"])
    case("V5-15 takes a modified-ciphertext case", dc15["reason"], "modified ciphertext")
    case("V5-15 carries its ACVP ciphertext after epk", field15[33:].hex(), dc15["c"])
    case("V5-15 carries a one-byte metadata tag",
         len(bytes.fromhex(ann15["metadata"])), 1)
    case("V5-15 supplies the announced address",
         len(bytes.fromhex(ann15["stealthAddress"])), 20)
    # Any 1568-byte hex string (an ML-KEM-1024 ct or ek) in the output must be one NIST
    # published, and so must the ct in a 1601-byte ephemeralPubKey and the ek in a 1634-byte
    # meta-address. A
    # synthesised ciphertext is the one artifact this generator must never produce. Each
    # yield is the places the value may sit, ct after epk or first.
    def long_hex(o):
        if isinstance(o, str) and all(c in "0123456789abcdef" for c in o):
            if len(o) == 2 * 1568:
                yield (o,)
            elif len(o) == 2 * 1601:
                yield (o[2 * 33:], o[:2 * 1568])
            elif len(o) == 2 * 1634:
                yield (o[2 * 66:],)

        elif isinstance(o, dict):
            for x in o.values():
                yield from long_hex(x)
        elif isinstance(o, list):
            for x in o:
                yield from long_hex(x)

    # A descriptor or a KEYS record (ERC-DDDD) holds a meta-address among other bytes, so in
    # the descriptor rows any value longer than an ek must contain a published ek somewhere.
    def ek_inside(o):
        if isinstance(o, str) and all(c in "0123456789abcdef" for c in o):
            if len(o) >= 2 * 1568:
                yield tuple(o[i:i + 2 * 1568] for i in range(0, len(o) - 2 * 1568 + 1, 2))
        elif isinstance(o, dict):
            for x in o.values():
                yield from ek_inside(x)
        elif isinstance(o, list):
            for x in o:
                yield from ek_inside(x)
    found = list(long_hex(body)) + list(ek_inside(descriptors))
    case("the descriptor rows carry an ek", len(list(ek_inside(descriptors))) > 0, True)
    case("KEM-length values appear in the output", len(found) > 0, True)
    case("and every one of them is a NIST-published value",
         [f for f in found if not any(at in known for at in f)], [])

    print("\n--check rejects edited, missing-row and absent-file states")
    root = tree(plan_of(**only(**{"1": ["V1-01"]})))
    run(root)
    rc, out = run(root, "--check")
    case("--check on a freshly generated tree passes", rc, 0)
    case("and says so", "matches a fresh generation" in out, True)
    # Compared before against after rather than against a literal list: the temp tree also
    # holds PLAN.md and tier1/, and a literal expectation would be asserting the fixture's
    # shape instead of the tool's behaviour.
    before = sorted(str(q.relative_to(root)) for q in root.rglob("*"))
    run(root, "--check")
    case("and writes nothing new",
         sorted(str(q.relative_to(root)) for q in root.rglob("*")), before)

    f = root / "vectors/section-1.json"
    body = json.loads(f.read_text())
    body["vectors"]["V1-01"]["expect"] = {"tampered": True}
    f.write_text(json.dumps(body, indent=2) + "\n")
    rc, out = run(root, "--check")
    case("an edited row exits 1", rc, 1)
    case("and names the row, not just the file", "V1-01 differs" in out, True)

    body["vectors"].pop("V1-01")
    f.write_text(json.dumps(body, indent=2) + "\n")
    rc, out = run(root, "--check")
    case("a row missing from the committed file exits 1", rc, 1)
    case("and says it is missing", "is missing from the committed file" in out, True)

    f.unlink()
    rc, out = run(root, "--check")
    case("an absent file exits 1", rc, 1)
    case("and says absent, not differs", "section-1.json: absent" in out, True)

    root = tree(plan_of(**only(**{"1": ["V1-01"]})))
    run(root)
    f = root / "vectors/section-1.json"
    body = json.loads(f.read_text())
    body["section"] = "§9"
    f.write_text(json.dumps(body, indent=2) + "\n")
    rc, out = run(root, "--check")
    case("a wrong section label exits 1", rc, 1)
    case("and names the file and both labels",
         "section-1.json" in out and "§9" in out and "Section1" in out, True)

    print("\nvecprim's primitives against committed fixtures")
    # §1 is pinned at the start of main() via `pin_section_1`, from ROOT rather than cwd.

    print("\nthe row comparison is representation-insensitive")
    # Directly, on the hoisted `canonical`. Through the CLI this was unreachable: nothing in the
    # tree currently emits an integer key or a tuple by a path any case exercises, so the mutation
    # that removed the JSON round trip survived the entire suite. Both shapes are asserted here
    # because both have caused a real false positive -- integer keys did, in an offset map.
    case("an integer key and its parsed string form compare equal",
         gv.canonical({0: "a", 5: "b", 16: "c"}),
         gv.canonical({"0": "a", "5": "b", "16": "c"}))
    case("a tuple and the list it parses back as compare equal",
         gv.canonical({"x": (1, 2, 3)}), gv.canonical({"x": [1, 2, 3]}))
    case("and genuinely different rows still differ",
         gv.canonical({"x": [1, 2]}) == gv.canonical({"x": [1, 3]}), False)

    print("\nusage")
    case("an unknown flag exits 2",
         run(tree(plan_of(**EMPTY)), "--bogus")[0], 2)
    case("the withdrawn --wave flag is now just an unknown flag",
         run(tree(plan_of(**EMPTY)), "--wave", "1")[0], 2)
    with tempfile.TemporaryDirectory() as t:
        case("a tree with no plan exits 2",
             subprocess.run([sys.executable, str(TOOL), t],
                            capture_output=True, text=True).returncode, 2)

    print()
    if FAILED:
        print(f"FAIL: {len(FAILED)} case(s): {', '.join(FAILED)}")
        return 1
    print("OK: gen_vectors and vecprim match the committed fixtures.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
