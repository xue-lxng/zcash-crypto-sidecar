# zcash-crypto-sidecar

A stateless, watch-only HTTP/JSON crypto sidecar for Zcash (Orchard, Ironwood and
Sapling). It runs next to a payment processor (Go, Python, anything that speaks
HTTP) and does the Zcash-specific cryptography with the real
[`librustzcash`](https://github.com/zcash/librustzcash) crates:

- validates merchant UFVKs (and rejects spending keys);
- derives a fresh diversified Unified Address per invoice;
- trial-decrypts compact blocks from `lightwalletd` for many keys at once
  (External = payments, Internal = change);
- decrypts full transactions (amount, recipient address, ZIP-302 memo, canonical txid);
- verifies payment disclosures (txid + amount + memo) for disputed invoices;
- builds ZIP-321 payment URIs, including split payments (merchant + platform fee).

There is no database, no wallet state, no spending key and no prover: the sidecar
cannot move funds, and restarting it loses nothing.

## Security model

| Property | How |
|---|---|
| Watch-only | Only UFVK/UIVK are accepted. Sapling extended spending keys, BIP-32 `xprv`/`tprv`, Sprout `SK…` keys and BIP-39 seed phrases are recognised and rejected with `SPENDING_KEY_REJECTED`. |
| No proving code | `orchard`, `sapling-crypto` and `zcash_primitives` are built with `default-features = false`: no `halo2_proofs`, `bellman` or `groth16` in the binary (`cargo tree` confirms). |
| No `unsafe` | `#![forbid(unsafe_code)]` plus the `unsafe_code = "forbid"` lint. |
| No secrets in logs | Viewing keys are never logged, echoed in errors, or printed by `Debug`. Request bodies, headers and query strings are not logged; long quoted values (and any long alphanumeric run, i.e. anything key-shaped) in JSON deserialization errors are redacted, and an unknown `network` is echoed only when short. |
| Privacy | A UFVK reveals every payment to the merchant. Keep the sidecar on an internal network only (the compose file publishes it on `127.0.0.1`), with no public ingress. Keys live only in an in-memory LRU cache. |
| DoS bounds | Body size (`MAX_BODY_MB`), keys per request, trial decryptions per scan/decrypt/verify (`MAX_SCAN_WORK`), and a per-request timeout. Heavy jobs (scan, decrypt, verify) run in parallel on a dedicated `CRYPTO_CONCURRENCY`-thread pool and are cancelled when the request times out or the client disconnects (they stop within one ~8k-trial chunk, so abandoned work does not pile up under retries). Light jobs (validate, derive) are admitted separately and never queue behind scans. A panicking handler returns a JSON `500`. |
| Observability | One INFO access-log line per request (method, path, status, latency, `x-request-id`); scans also log key/tx counts and work. `x-request-id` is taken from the caller or generated, and echoed in the response. |
| Container | Multi-stage build onto `scratch`: the binary plus only the glibc libraries it links (~9 MB image, no shell or package manager), non-root UID 10001, read-only root FS and `cap_drop: ALL` in compose, built-in health check (no curl in the image). |

## Quick start

```bash
docker compose up --build -d
curl -s localhost:8080/health
# {"status":"ok","service":"zcash-crypto-sidecar","version":"0.1.0"}
```

Without Docker (tested with stable Rust 1.100):

```bash
cargo run --release
```

### Configuration (environment)

| Variable | Default | Meaning |
|---|---|---|
| `BIND_ADDR` | `127.0.0.1:8080` (`0.0.0.0:8080` in the image) | Listen address. The API has no authentication: listen beyond loopback only on an isolated internal network |
| `MAX_BODY_MB` | `10` | Max request body (MiB) |
| `KEY_CACHE_SIZE` | `10000` | Parsed viewing keys kept in memory (LRU/TinyLFU, `moka`) |
| `REQUEST_TIMEOUT_SECS` | `30` | Per-request timeout (`503 TIMEOUT`; the work is cancelled) |
| `MAX_KEYS_PER_REQUEST` | `1000` | Max entries in `keys[]` |
| `MAX_SCAN_WORK` | `500000` | Max trial decryptions per `/v1/compact/scan`, `/v1/tx/decrypt` or `/v1/tx/verify-disclosure` (outputs × IVKs of all key entries, see below). Measured ≈ 41 000 trial decryptions/s per core (release build, `cargo bench --bench throughput`), so the default takes ≈ 12 s on one core and proportionally less with more `CRYPTO_CONCURRENCY`. Raise it together with `REQUEST_TIMEOUT_SECS` |
| `CRYPTO_CONCURRENCY` | CPU count | Threads in the crypto pool; also the max number of heavy and of light jobs admitted at once (each) |
| `LOG_FORMAT` | `text` (`json` in the image) | Log format |
| `RUST_LOG` | `info` | `tracing` filter |

## API

All endpoints take and return `application/json`. **All amounts are integer zatoshi
(`u64`; 1 ZEC = 100 000 000 zatoshi)**: never floats. `network` is `"mainnet"` or
`"testnet"`, and keys/addresses must match it (`uview1…`/`u1…` vs `uviewtest1…`/`utest1…`).

Runnable request bodies for every endpoint live in [`examples/requests/`](examples/requests).
They use testnet keys derived from public test seeds: never send funds to them.
To regenerate them, run `cargo test --test gen_examples -- --ignored`.

### Errors

Every error has the same envelope:

```json
{"error": {"code": "NETWORK_MISMATCH", "message": "keys[0] (key_id \"merchant_1\"): key is encoded for testnet, but the request network is mainnet"}}
```

| HTTP | `code` |
|---|---|
| 400 | `INVALID_REQUEST` (bad JSON, missing or unknown fields, wrong types), `INVALID_NETWORK`, `NETWORK_MISMATCH`, `INVALID_KEY`, `SPENDING_KEY_REJECTED`, `INVALID_HEX`, `INVALID_FIELD_VALUE`, `INVALID_TRANSACTION`, `INVALID_ADDRESS`, `INVALID_AMOUNT`, `INVALID_MEMO`, `INVALID_PAYMENT_REQUEST`, `ADDRESS_GENERATION_FAILED`, `LIMIT_EXCEEDED` |
| 404 / 405 | `NOT_FOUND` / `METHOD_NOT_ALLOWED` |
| 413 | `PAYLOAD_TOO_LARGE` |
| 415 | `UNSUPPORTED_MEDIA_TYPE` |
| 500 | `INTERNAL` |
| 503 | `TIMEOUT`: the request exceeded `REQUEST_TIMEOUT_SECS` and its work was stopped. Do not retry the same request: split it into smaller batches. |

`INVALID_FIELD_VALUE` also covers `block_height` values below Sapling activation
(testnet 280 000, mainnet 419 200), typically an unset integer field sent as `0`.

**Unknown fields are rejected** (part of the contract): a typo such as
`diversifierIndex` returns a 400 and is never silently ignored. Clients must therefore
not send fields this version does not know: deploy the sidecar before the callers that
use new request fields.

### `GET /health`

```bash
curl -s localhost:8080/health
```
```json
{"status": "ok", "service": "zcash-crypto-sidecar", "version": "0.1.0"}
```

### `POST /v1/keys/validate`

Validates a merchant UFVK at onboarding.

```bash
curl -s localhost:8080/v1/keys/validate -H 'content-type: application/json' \
  -d @examples/requests/keys_validate.json
```
```json
{"valid": true, "network": "testnet", "key_type": "ufvk",
 "pools": {"orchard": true, "sapling": true, "transparent": false}}
```

A key that is unusable returns `200` with `valid: false` and a reason. Reasons
include a spending key, the wrong network, garbage input, a UIVK, or a key with no
shielded component:

```json
{"valid": false, "network": "mainnet", "error": {"code": "NETWORK_MISMATCH", "message": "..."}}
```

A malformed request (bad JSON, `network: "regtest"`) returns `400`.

### `POST /v1/address/derive`

```bash
curl -s localhost:8080/v1/address/derive -H 'content-type: application/json' \
  -d '{"network":"testnet","ufvk":"uviewtest1...","diversifier_index":42}'
```
```json
{"unified_address": "utest1...", "requested_index": 42, "used_index": 42, "receivers": ["orchard", "sapling"]}
```

The address contains every shielded receiver the key has (Orchard and/or Sapling) and
never a transparent one. About half of all Sapling diversifier indices are invalid. When
the requested index is one of them, the sidecar moves forward to the next valid index
(`find_address`) and returns it as `used_index`.

> **Allocate invoice indices from `used_index + 1`, not `requested_index + 1`.**
> If index *n* is invalid for Sapling, requests for *n* and *n+1* both return the
> same address (`used_index = n+1`). Store `used_index` per invoice and treat it as
> unique (e.g. a DB unique constraint on `(ufvk_id, used_index)`).

### `POST /v1/compact/scan`

Trial-decrypts compact transactions (from lightwalletd `CompactBlock.vtx`) with many keys
in one batched pass.

```bash
curl -s localhost:8080/v1/compact/scan -H 'content-type: application/json' \
  -d @examples/requests/compact_scan.json
```

Request (per transaction; all three arrays are optional):

```json
{
  "network": "testnet",
  "keys": [{"key_id": "merchant_1", "ufvk": "uviewtest1..."}, {"key_id": "platform_fee", "ufvk": "uviewtest1..."}],
  "transactions": [{
    "txid": "<anything you want echoed back>",
    "block_height": 4736728,
    "orchard_actions":  [{"index": 0, "nullifier": "<32B hex>", "cmx": "<32B hex>", "ephemeral_key": "<32B hex>", "ciphertext": "<52B hex>"}],
    "ironwood_actions": [{"index": 0, "nullifier": "<32B hex>", "cmx": "<32B hex>", "ephemeral_key": "<32B hex>", "ciphertext": "<52B hex>"}],
    "sapling_outputs":  [{"index": 0, "cmu": "<32B hex>", "ephemeral_key": "<32B hex>", "ciphertext": "<52B hex>"}]
  }]
}
```

Response (ordered by transaction, then pool, then index):

```json
{"matches": [
  {"txid": "...", "block_height": 4736728, "key_id": "merchant_1",   "pool": "orchard", "action_index": 0, "value_zatoshi": 4950000, "scope": "external", "diversifier_index": 42},
  {"txid": "...", "block_height": 4736728, "key_id": "platform_fee", "pool": "orchard", "action_index": 1, "value_zatoshi": 50000,   "scope": "external", "diversifier_index": 0},
  {"txid": "...", "block_height": 4736728, "key_id": "merchant_1",   "pool": "orchard", "action_index": 2, "value_zatoshi": 1000000, "scope": "internal", "diversifier_index": null}
]}
```

- `diversifier_index` identifies the invoice address that was paid (External scope;
  `null` for change). Credit invoices on `(key_id, diversifier_index)` directly from
  the scan; `/v1/tx/decrypt` is only needed for memos.
- The same viewing key may be registered under several `key_id`s: every match is
  reported once per `key_id`, consistently with `/v1/tx/decrypt`.
- `scope: "internal"` is change returned to the key's own wallet, not a payment.
  Filter it out when crediting invoices.
- `action_index` is the action index for Orchard/Ironwood and the output index for
  Sapling, i.e. the position inside the respective `CompactTx` list.
- Compact data has no memo. Call `/v1/tx/decrypt` for matching transactions.
- Cost = (orchard + ironwood actions) × (Orchard IVKs: 2 per UFVK entry) + sapling
  outputs × (Sapling IVKs: 2 per UFVK entry). A key repeated under several `key_id`s is
  decrypted once but charged per entry, because its matches are reported per entry.
  Requests above `MAX_SCAN_WORK` are rejected with `LIMIT_EXCEEDED`: split them by
  blocks. `/v1/tx/decrypt` and `/v1/tx/verify-disclosure` (one key) use the same
  formula and limit for the transaction's outputs.

### `POST /v1/tx/decrypt`

```bash
curl -s localhost:8080/v1/tx/decrypt -H 'content-type: application/json' \
  -d @examples/requests/tx_decrypt.json
```
```json
{
  "txid": "<canonical big-endian hex txid>",
  "notes": [{
    "key_id": "merchant_1", "pool": "orchard", "output_index": 0, "value_zatoshi": 4950000,
    "scope": "external", "recipient_address": "utest1...", "diversifier_index": 42,
    "memo_type": "text", "memo_utf8": "inv:42", "memo_hex": "696e763a3432000000…(1024 hex chars)"
  }]
}
```

`block_height` is optional but recommended (see *Integration notes*). Notes are
ordered by `keys[]` order, then pool, then index.

**ZIP-302 memo rules** (`memo_hex` is always the full 512 bytes):

| First byte | `memo_type` | `memo_utf8` |
|---|---|---|
| `0xF6` followed by 511 zero bytes | `empty` | `null` |
| `<= 0xF4`, zero-trimmed content is valid UTF-8 | `text` | the text |
| `<= 0xF4`, not valid UTF-8 | `arbitrary` | `null` |
| `0xFF` | `arbitrary` | `null` |
| `0xF5`, `0xF7`–`0xFE`, or `0xF6` followed by non-zero bytes (reserved by ZIP 302) | `future` | `null` |

### `POST /v1/tx/verify-disclosure`

Checks a transaction that a payer submits as proof of payment, e.g. for a `SUSPENDED` invoice.
Send exactly one of `ufvk` or `uivk`.

> **Security: never trust payer-supplied bytes.** The sidecar does not verify proofs,
> signatures, consensus rules or chain inclusion. Anyone can build a well-formed
> transaction to your public address with any amount and memo, compute its txid, and
> never broadcast it. The safe flow is:
>
> 1. take only the txid from the payer;
> 2. fetch the raw transaction from your own node / lightwalletd
>    (`GetTransaction`) and check it is mined with enough confirmations;
> 3. call this endpoint with those bytes and `"tx_source": "node"`.
>
> With the default `"tx_source": "payer"`, `verified` is **always `false`**: a match is
> reported as `cryptographic_match: true` plus the reason `TX_NOT_FROM_NODE`.

```bash
curl -s localhost:8080/v1/tx/verify-disclosure -H 'content-type: application/json' \
  -d @examples/requests/verify_disclosure.json
```

Request fields: `network`, `raw_tx_hex`, `expected_txid`, `ufvk` | `uivk`,
`expected_amount_zatoshi`, and optionally `expected_memo_utf8`, `block_height`,
`amount_match` (`"exact"` by default, or `"at_least"`) and `tx_source` (`"payer"` by
default, or `"node"`).

```json
{
  "verified": false,
  "cryptographic_match": false,
  "tx_source": "node",
  "txid": "…", "expected_txid": "…", "key_type": "ufvk",
  "matched_amount_zatoshi": 4950000,
  "reasons": [{"code": "AMOUNT_MISMATCH", "message": "received 4950000 zatoshi, expected exactly 5000000"}],
  "notes": [ …all notes decrypted by the key, same shape as /v1/tx/decrypt… ]
}
```

Rules: the canonical txid must equal `expected_txid` (case-insensitive). The amount
counted is the sum of External-scope notes whose text memo equals
`expected_memo_utf8`, or of all External-scope notes if no memo is given. Change never
counts. Reason codes: `TX_PARSE_FAILED` (then `txid` is `null`), `TXID_MISMATCH`,
`NO_NOTES_FOR_KEY`, `MEMO_MISMATCH`, `AMOUNT_MISMATCH`, and `TX_NOT_FROM_NODE` (every
check passed but `tx_source` is `payer`). `verified` = `cryptographic_match` and
`tx_source == "node"`. Malformed input (bad hex, both keys or neither) returns `400`.

### `POST /v1/zip321/build`

```bash
curl -s localhost:8080/v1/zip321/build -H 'content-type: application/json' \
  -d @examples/requests/zip321_build.json
```
```json
{"uri": "zcash:?address=utest1…&amount=0.0495&label=Order%20%2342&memo=aW52OjQy&address.1=utest1…&amount.1=0.0005&memo.1=aW52OjQy",
 "total_zatoshi": 5000000}
```

Each payment takes `address`, `amount_zatoshi` (> 0, ≤ MAX_MONEY), and optionally
`memo_utf8` (1–512 UTF-8 bytes, base64url-encoded by the `zip321` crate), `label` and
`message` (each at most 512 bytes). The sidecar checks that every address belongs to
`network` and that no memo goes to a transparent-only address. A single payment
produces the short form `zcash:<address>?amount=…`. The result is round-trip checked
with `TransactionRequest::from_uri` before it is returned.

## Integration notes for Go / Python callers

1. **Invoice index allocation.** If you allocate from `requested_index`, two invoices can
   get the same address. Allocate from `used_index + 1` and keep `(key, used_index)`
   unique; see [`POST /v1/address/derive`](#post-v1addressderive).
2. **Byte order.** Compact fields (`nullifier`, `cmx`, `cmu`, `ephemeral_key`,
   `ciphertext`) are the raw protobuf `bytes`, hex-encoded as-is (protocol order,
   no reversal). `CompactTx.hash` is also in protocol (little-endian) order. The `txid`
   you send to `/compact/scan` is an opaque label and is echoed back unchanged.
   `/tx/decrypt` and `/tx/verify-disclosure` return the canonical display txid
   (byte-reversed, as in block explorers and `GetTransaction` requests). Normalise
   before you join the two.
3. **`block_height` and `BranchId`.** v5/v6 transactions carry their consensus branch
   id, so parsing never depends on the height. The height still matters for:
   (a) v4-and-older transactions, whose branch is derived from it; and (b) Sapling
   ZIP-212 note plaintext rules (`Off` before Canopy, `GracePeriod` for 32 256 blocks,
   `On` after). Without a height the sidecar assumes the newest branch and
   `Zip212Enforcement::On`, which is correct for anything mined since 2021 (a real v4
   testnet transaction is covered by the tests in both modes). Pass the mined height
   when you have it, or the expected height for mempool transactions. Heights below
   Sapling activation are rejected with `INVALID_FIELD_VALUE`: in Go, make the field a
   pointer (`*uint32`, omitted when unknown) so an unset value is not sent as `0`.
4. **Ironwood (NU6.3).** This crate set (`zcash_primitives 0.31`, `orchard 0.16`) knows
   NU6.3 (testnet 4 134 000, mainnet 3 428 143) and NU7. After NU6.3, v6 transactions can
   carry an Ironwood bundle: the same Orchard keys and addresses, but note plaintext
   version 3 and a separate value pool. Full decryption handles it automatically
   (`"pool": "ironwood"`). For compact scanning, pass `CompactTx.ironwood_actions`
   (proto tag 9) as `ironwood_actions`. If you forget, payments in that pool are missed.
5. **`recipient_address`.** Orchard and Sapling notes contain only the receiver, not
   the full UA. For External notes the sidecar recovers the diversifier index from the
   receiver and re-derives the exact invoice UA (same request as `/address/derive`).
   It also returns `diversifier_index`: match invoices on `(key_id, diversifier_index)`
   rather than on the address string. For Internal
   (change) notes there is no invoice address. `recipient_address` is then the bare
   receiver (an Orchard-only UA, or a `ztestsapling1…`/`zs1…` address) and
   `diversifier_index` is `null`. A sender who pays to a receiver your key cannot
   attribute still produces a note, but `diversifier_index` is `null`.
6. **Scopes and UIVK.** A UFVK gives External and Internal IVKs, so change can be
   detected. A UIVK (accepted only by `/tx/verify-disclosure`) has the External scope
   only.
7. **Transparent funds.** They are not scanned: the sidecar only trial-decrypts shielded
   outputs. `pools.transparent` only reports whether the UFVK contains a transparent
   component.
8. **Caching.** Parsed keys are cached by `(network, kind, encoded key)` (all-uppercase
   Bech32m is folded to lowercase). The first use of a key costs a Bech32m/F4Jumble
   decode plus curve checks and IVK pre-computation; later uses are a hash lookup.
   Concurrent first uses of the same key are coalesced into one parse. Size the cache
   to at least the number of active merchants.
9. **Test coverage caveat.** The test transactions are real encrypted notes inside
   v5/v6 transactions (NU6.1, NU6.3 and NU7 epochs) built and parsed with the same
   `zcash_primitives`, using dummy proofs and signatures. Before production, replay a
   sample of real testnet transactions and compact blocks from your lightwalletd through
   `/v1/tx/decrypt` and `/v1/compact/scan`.
10. **Timeouts and retries.** A `503 TIMEOUT` means the batch was too big for
   `REQUEST_TIMEOUT_SECS` on the current load; its work has been stopped. Retry with a
   smaller batch and backoff. Send an `x-request-id` header to correlate your logs with
   the sidecar's. The compose file sets `stop_grace_period: 35s` so that in-flight
   requests can finish on deploy; keep it above `REQUEST_TIMEOUT_SECS` if you change it.
11. **Precision.** Amounts are exact in a JavaScript `number`, since MAX_MONEY < 2^51.
   Indices (`requested_index`, `used_index`, `diversifier_index`) are `u64` and can
   exceed 2^53 if you request large indices: in JavaScript, parse them with a
   `BigInt`-aware JSON parser or keep allocated indices below 2^53.

## librustzcash crate versions

The set is pinned to the one used by `zcash_client_backend 0.25.0`, the latest stable
release when this was written (newer `-pre` releases exist and are deliberately not used):

| Crate | Version | Features |
|---|---|---|
| `zcash_keys` | 0.17.0 | `std`, `orchard`, `sapling` (no `transparent-inputs`) |
| `zcash_primitives` | 0.31.1 | `std` only (no `circuits`, no `multicore`) |
| `zcash_protocol` | 0.11.0 | `std` |
| `zcash_address` | 0.14.1 | `std` |
| `zcash_note_encryption` | 0.5.1 | default |
| `orchard` | 0.16.0 | `std` only (no `circuit`) |
| `sapling-crypto` | 0.9.0 | `std` only (no `circuit` → no bellman/groth16) |
| `zip32` | 0.3 | default |
| `zip321` | 0.10.0 | default |

## Development

```bash
cargo test                                   # 206 tests (+1 ignored example generator)
cargo bench --bench throughput               # trial decryptions/s behind MAX_SCAN_WORK
cargo fmt --check
cargo clippy --all-targets -- -D warnings
docker build -t zcash-crypto-sidecar:local .
```

The crypto tests derive a deterministic `UnifiedSpendingKey` from a fixed 32-byte seed
(test code only). They encrypt real Orchard, Ironwood and Sapling notes with
`zcash_note_encryption`, wrap them in genuine v5/v6 transactions serialized by
`zcash_primitives`, and run them through compact scan, full decryption and disclosure
verification. Proofs and signatures in those fixtures are dummy bytes of the canonical
length: parsing and trial decryption never verify them, and real ones would need the
prover features this sidecar excludes.

| Test target | Covers |
|---|---|
| unit (`src/`) | config parsing, spending-key heuristics, chunk sizing, memo decoding |
| `tests/crypto.rs` | derivation, key validation, scan/decrypt across pools, NU7, disclosure, ZIP-321 |
| `tests/http.rs` | every endpoint's contract and error codes, documented example requests |
| `tests/limits.rs` | each configured or protocol limit at its boundary and one past it |
| `tests/zip212.rs` | Sapling 0x01/0x02 note plaintexts before Canopy, in the grace period, after it |
| `tests/hardening.rs` | timeout cancellation, pool isolation, duplicate keys, key cache, panics |
| `tests/shutdown.rs` | graceful shutdown finishes in-flight requests over a real socket |
| `tests/logging.rs` | JSON access log fields and request ids, no keys in logs |

## License

MIT, see [LICENSE](LICENSE).
