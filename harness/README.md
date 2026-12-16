# Gas benchmarks

From the Rust schemeId 5 fixture (`cargo run --example emit_channel_json -p pqsa-channel`),
using a fresh Prague Anvil, pinned ERC-5564 and ERC-6538 runtime bytecode, creating real
transactions, then reading receipt `gasUsed`.

- `announcement`: standalone ERC-5564 `announce()` calls: the classical reference, the
  fixture channel's opening (a schemeId 3 announcement), the same opening in ERC-BBBB's blob
  form, and its first memo (schemeId 5), each also with ERC-5564's token metadata. The blob
  form's versioned hash is a placeholder, and no blob is sent: its rows are the announcement's
  gas alone, and blob gas is not measured
- `registration`: first `registerKeys` on the canonical ERC-6538 registry, one fresh
  registrant per row: the classical reference, the recipient's schemeId 3 meta-address, its
  one-byte schemeId 5 entry, and the same recipient's 34-byte entry in ERC-DDDD's descriptor
  form, alone and with an `ipfs://` URI of the descriptor. The descriptor itself is the
  fixture's, and stays off chain
- `payment`: announce, fund the stealth address, spend with the derived key, for the
  opening (schemeId 3, counter 0) and for the memo (schemeId 5, counter 1)

From the repository root:

```bash
python3 harness/bench.py all --check
python3 harness/bench.py all --update
```

`--check` reruns every transaction and requires `measured.json` to match.
`--update` rewrites those files.
Pass `announcement`, `registration`, or `payment` instead of `all` for one benchmark.

`measured.json` stores hardfork, contract identity, fixture identity, calldata length, zero-byte count, and `gasUsed`.
Each row also carries `payload_zero_bytes` and `upper_bound_gas` -- what the same transaction would cost with no zero byte in its payload.
That one is DERIVED from the row beside it by `harness/eip7623.py`, not measured, and it is the only published number that is not a receipt.

## How the committed receipts were produced

The committed `measured.json` files were written by `python3 harness/bench.py all --update`
on Anvil from Foundry 1.5.1-stable, at the Prague hardfork, and `--check` passes against them.
Before the move to ML-KEM-1024, the same Anvil also reproduced every receipt this tree had
committed for ML-KEM-768, which had been executed with revm 19.7.0 because Foundry could not be
installed where they were produced. The receipts were re-measured again for the generic
channel, whose fixture changed (the opening is now announced under schemeId 3).

`python3 harness/bench.py all --check` re-runs every transaction on Anvil and fails if any
receipt differs.
