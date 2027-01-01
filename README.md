# zkapi-stealth-credits

Anonymous prepaid API credits for AI agents. An agent pays for credits with an ERC-8441 stealth
payment and spends them with rate-limit nullifiers, with the goal that the provider cannot link
requests to each other or to the deposit. Credits are prepaid API usage units for one provider;
the project creates no transferable asset.

Related work: the private AI proxy and zkAPI work by Vitalik Buterin and others,
<https://ethresear.ch/t/zk-api-usage-credits-llms-and-beyond/24104> and
<https://blog.ethereum.org/2026/10/01/introducing-zkapi>.

Author: Sirius (@siriusthemaster). License: MIT.

Status: parts 1 and 2 of 3 (credit vault contracts and proof circuit; agent client and CLI).
Research code, local only, not reviewed by a third party. Do not deploy it.

## Layout

| path | what |
|---|---|
| `contracts/src/CreditVault.sol` | vault: denominations, deposit with ERC-8441 announcement, keccak commitment trees, settlement nullifiers, exits |
| `contracts/src/TestAsset.sol` | local ERC-20 test asset (anyone can mint) |
| `contracts/test/` | unit tests, Foundry invariants, a small cheatcode interface (no external test library) |
| `circuits/` | Rust crate `credit-stark`: STARK AIR, prover and verifier (winterfell), Rescue tree, provider state, ERC-8441 scheme 3 |
| `fixtures/` | ERC-8441 known answers (from erc8441-ts) and the Rust to Solidity parity fixture |
| `docs/PROOF-SYSTEM.md` | proof system, trusted setup (none), statement, trace, what is real |
| `client/` | Rust crate `credit-client`: agent library, `zkcredit` CLI, `zkcredit-bench` |
| `client/tests/` | anvil tests: restore after 2,000+ blocks, foreign seed, spends, rate limits |
| `scripts/ef_clean_scan.py` | content scan, must pass before every commit |
| `scripts/measure-gas-anvil.sh` | full transaction gas on a local anvil node |
| `scripts/client-cli-anvil.sh` | CLI walk-through on a local anvil node |

## How it works

1. **Keys.** The agent has an ERC-8441 scheme 3 meta-address (secp256k1 plus ML-KEM-768) from a
   128-byte seed.
2. **Deposit.** The agent pays to a one-time stealth address of its own meta-address and derives
   the note secrets `nk` and `s` from that address's one-time private key. It computes the
   commitment `C = H(nk, s, credits)` and calls `CreditVault.deposit` with one of three fixed
   denominations (100, 1,000 or 10,000 credits at a fixed price per credit, in ETH or in the test
   asset). The vault checks the exact amount and that `C` is new and canonical, appends `C` to the
   keccak Merkle tree of that denomination and emits an ERC-5564 `Announcement` (schemeId 3,
   view tag first in `metadata`). Because the note secrets come from the stealth key, the agent
   can find its notes again from the seed alone by scanning announcements.
3. **Spend.** For each API request the agent sends a STARK proof that it owns some leaf of the
   tree of its denomination (the provider rebuilds that tree with Rescue nodes from the
   `CreditDeposited` events), plus two nullifiers: a credit nullifier for credit slot
   `0 <= slot < credits` and a rate nullifier bound to epoch, audience and rate slot
   `0 <= rate_slot < rate_limit`. The request body is bound to the proof. The provider rejects a
   used credit nullifier (replay, double spend) or a used rate nullifier (rate limit).
4. **Settlement.** The provider publishes accepted credit nullifiers with `recordSpends` and is
   paid per credit. Each nullifier is accepted once.
5. **Exit (withdrawal of unused credit).** The agent proves membership and reveals its note's
   credit key `K`. The provider counts the used slots, burns the rest and signs an EIP-712 voucher
   `(denomination, exitNullifier, refundCredits, recipient, deadline)` bound to the chain id and
   the vault address. Anyone can submit it; the vault pays the recipient once per exit nullifier.

Domain separation: all STARK hashes carry `domain = keccak(label, chainId, vault) mod p` in the
capacity plus a tag per use, and exit vouchers use an EIP-712 domain with chain id and vault.

## Agent client (part 2)

`client/` is what an AI agent runs. Library entry point `credit_client::Client`, CLI `zkcredit`.

* **Seed.** One 128-byte ERC-8441 keygen seed (`zkcredit keygen`). It is the only secret the agent
  must keep; the library and the CLI never write it (the CLI reads it from an environment
  variable).
* **Deposit.** `Client::deposit` draws fresh sender randomness, pays to a one-time stealth address
  of the agent's own meta-address and derives the note from that address's one-time key. A funding
  account sends the denomination plus gas to the stealth address; the stealth address then sends
  `CreditVault.deposit` itself, as an EIP-1559 transaction signed with its one-time key. The note
  is then picked up by the same scan code that a restore uses.
* **Scan.** `Client::sync` reads `CreditDeposited` and `Announcement` logs of the vault in chunks of
  1,000 blocks, appends every commitment to the local copy of its denomination tree, runs the
  ERC-8441 check (view tag, then full stealth address) on every announcement, rebuilds matching
  notes and keeps only those whose commitment equals the one derived from the one-time key. After
  each sync the local trees must equal the vault's keccak roots and sizes, or sync fails.
* **Witness.** The client keeps every level of each Rescue tree in memory, so a witness (path and
  root) is a lookup; a new deposit costs one path update.
* **Per-request proof.** `reserve` hands out one credit slot and one rate slot for
  `(audience, epoch)` under a lock and writes the encrypted state before any proving starts, so
  concurrent requests and crashes never reuse a slot. `prove` builds the STARK for the request
  body; several threads can prove at once. `request` does reserve, prove and submit and handles the
  answer: a used credit slot (spent before a restore) stays burned and the next one is tried, a
  used rate slot moves to the next rate slot, `RateLimited` is returned when the epoch's slots are
  gone, and any other rejection (expired epoch, wrong audience, unknown root) gives both slots back.
* **Encrypted state.** `state.bin` is ChaCha20-Poly1305 with a key from HKDF-SHA256 over the seed,
  bound to chain id and vault (also as associated data). The plaintext (one-time keys, slot
  counters, cached public leaves) exists only in memory; writes go to a 0600 temporary file that
  is synced and renamed. A foreign seed, another vault or a flipped byte gives `Decrypt`.
* **Restore.** With an empty state directory, `open` plus `sync` rebuilds every note from the seed
  and the chain. Slots settled on chain (`creditNullifierUsed`) are skipped, probing until 8
  consecutive unsettled slots. Slots that were spent but not yet settled cannot be seen on chain;
  the provider reports them as used and the client moves past them.
* **CLI.** `zkcredit keygen | meta | deposit | sync | balance | prove | verify | deploy-local`
  (run it without arguments for the options). `prove` writes a JSON envelope (public inputs and
  proof); `verify` checks an envelope locally against trees rebuilt from the chain.

## Run

```
python3 scripts/ef_clean_scan.py                     # content scan
forge build && forge test                            # unit tests and invariants
cargo test --workspace --release && cargo test --workspace   # STARK, stealth, client (anvil), release and debug
./scripts/measure-gas-anvil.sh                       # gas on local anvil
./scripts/client-cli-anvil.sh                        # CLI walk-through on local anvil
./target/release/zkcredit-bench 50 1000              # client proving time, proof size, memory
```

The client tests start their own anvil processes on free local ports (Foundry must be
installed) and deploy the vault from `contracts/out` (they run `forge build` if it is missing).

Everything runs locally and needs no external RPC. Keys in tests are disposable test keys.

## Measured numbers (part 1)

Measured on 1 Jan 2027 on an Apple M2, forge 1.10.1, anvil 1.10.1, solc 0.8.28 (optimizer 10,000
runs), rustc 1.100.1, winterfell 0.13.1 single thread. All numbers are local measurements (local
anvil chain 31337 or the forge test EVM), not mainnet figures.

Gas, full transaction on local anvil (`scripts/measure-gas-anvil.sh`, receipt `gasUsed`, calldata
included; the 1,121-byte announced key is part of every deposit):

| operation | gasUsed |
|---|---|
| deposit ETH, first leaf of a tree | 178,111 |
| deposit ETH, leaves 1, 2, 3 | 128,746 / 111,622 / 130,753 |
| deposit ETH, first leaf of a second denomination | 161,028 |
| deposit test asset, leaf 0 / leaf 1 | 218,655 / 152,190 |
| exit ETH, recipient already funded | 67,591 |
| exit ETH, recipient is a new account | 94,887 |
| exit test asset | 93,633 |

Gas, execution inside the forge test EVM (`test_gasMeasurements`, `gasleft` around the call, no
intrinsic cost): deposit ETH 193,386 (leaf 0), 139,422 (leaf 1), 126,263 (leaf 11); deposit test
asset 221,963 (leaf 0), 153,036 (leaf 1); exit ETH 78,144; exit test asset 101,835;
`recordSpends` with 1 nullifier 68,963 (includes paying a provider account that was empty),
with 10 nullifiers 270,071.

STARK (release build, `cargo test --release --test spend proof_metrics`, 5 runs):

| metric | value |
|---|---|
| proof size | 34,495 bytes |
| proving time | 32.3 to 40.8 ms |
| verification time | 0.4 to 0.7 ms |
| conjectured security reported by winterfell | 127 bits |
| trace | 27 columns by 256 rows, tree depth 20 |

Tests: 20 Rust tests (12 spend and exit, 3 adversarial traces, 4 ERC-8441 known answers and
recipient detection, 1 fixture parity) and 17 Foundry tests (15 unit, 2 invariant suites with 2
invariants each, 256 runs by 64 calls, 0 reverts).

Not measured yet: proving memory, proving time on other machines, gas on any public network.
(Proving memory was measured in part 2, below.)

## Measured numbers (part 2)

Measured on 1 Jan 2027 on the same Apple M2 (8 cores), rustc 1.100.1, anvil 1.10.1, release build.
All numbers are local measurements. The machine was shared with other jobs during the runs
(load average 22 to 48), so timings are upper-side and spread widely; rerun on an idle machine
before quoting them.

Client proving (`./target/release/zkcredit-bench 50 1000`: 50 proofs, tree of 1,000 leaves,
prover single threaded):

| metric | value |
|---|---|
| proving time per request | min 30.7 ms, median 41.1 ms, p95 70.4 ms, max 74.1 ms |
| local verification | median 0.39 ms, p95 0.76 ms |
| proof size | 32,385 to 34,945 bytes, median 33,984 (hex in the JSON envelope doubles it) |
| peak heap allocated by one proof (counting allocator) | 4.3 MiB |
| max RSS of one `zkcredit prove` process (`/usr/bin/time -l`, CLI walk-through) | 8.3 MB (peak footprint 5.6 MB); an earlier run 9.2 MB |
| max RSS of the bench process (includes 8 parallel proofs) | 47.4 MiB |
| 8 requests proved on 8 threads by one client | 109.5 ms wall (60.1 ms in the 20,000-leaf run) |
| witness lookup (path and root from the cached tree) | about 0.001 ms |
| tree build at restore | 81.0 ms for 1,000 leaves, 1,647 ms for 20,000 leaves |
| append one leaf | 1.5 to 2.8 ms |
| ERC-8441 scan of one announcement | 185 to 252 us |

With 20,000 leaves (`zkcredit-bench 10 20000`) proving was min 33.0 ms, median 46.1 ms, p95
59.7 ms: proving cost does not depend on the number of leaves (depth is fixed at 20).

Restore on local anvil (`client/tests/restore.rs`): two agents deposit four times with 1,000, 700
and 400 empty blocks in between; agent A spends 3 credits, the provider settles 2 of them on
chain; A's state directory is deleted and A restores from the seed alone at head block 2,120, the
first deposit being at block 3 (the test asserts at least 2,000 blocks in between). It finds exactly its 2 notes out of
4 deposits, equal commitments, leaf indices and one-time keys, skips the 2 settled slots, and on
the next request walks past 1 used credit slot and 3 used rate slots. The CLI walk-through does
the same with the CLI at head block 2,105. Deposit transactions are sent from the stealth address
(receipt `from` checked).

Tests: 10 new Rust tests in `client/` (1 tree cache unit test, 2 restore tests, 7 spend tests), 30
Rust tests in total, release and debug builds; 17 Foundry tests unchanged.

| test | checks |
|---|---|
| `restore_from_seed_after_2000_blocks_and_foreign_seed` | restore, settled slot skip, used slot recovery, foreign seed finds 0 of 4 deposits and gets `Exhausted`, other agent restores only its own notes, state file does not open with a foreign seed, no plaintext seed, key, note secret, commitment or field name in `state.bin`, flipped byte detected |
| `state_of_one_vault_is_not_accepted_for_another` | state bound to chain id and vault |
| `proof_generation_and_local_verification` | STARK verify, JSON round trip, provider fed only from chain logs accepts, changed body and flipped proof byte rejected |
| `exhaustion_of_credits` | 4 of 4 credits spent, then `Exhausted` with no state change; slot 4 does not prove |
| `concurrent_requests_get_distinct_nullifiers` | 8 threads, 8 distinct credit and rate nullifiers, all accepted, then `Exhausted` |
| `replay_is_rejected` | resubmitted envelope rejected (`CreditSlotUsed`), later epoch `WrongEpoch` |
| `expired_epoch_is_rejected_and_the_credit_is_kept` | stale epoch rejected, slots given back, accepted in the new epoch, one credit used in total |
| `rate_limit_per_epoch` | limit 2 per epoch, third request `RateLimited` at no credit cost, next epoch works, a second client on the same seed walks past used slots then hits the limit |
| `cross_provider_reuse_is_rejected` | envelope for provider A refused by provider B (`WrongAudience`), rewritten audience fails the proof, provider of another vault refuses it (`WrongDomain`) |

## What this does not cover

* **No zero knowledge yet.** winterfell 0.13.1 has no hiding mode, so spend proofs may leak
  witness information to the provider. Unlinkability is a goal, not a property of this part.
  See `docs/PROOF-SYSTEM.md`.
* **No on-chain proof verification.** The vault does not verify STARK proofs. The provider key is
  trusted to settle only nullifiers from valid proofs and to sign honest refunds. The vault only
  bounds the damage: settled plus refunded credits never exceed issued credits, and every
  nullifier pays once. A dishonest provider can still take the unspent credit of any depositor,
  or refuse exits.
* **Exit links one note.** Exiting reveals `K`, so the provider can link the spends of that note
  after the fact.
* **Per-note accounting is off chain.** The vault cannot tell which settled nullifiers belong to
  which note; matching spends to exits is the provider's bookkeeping (`circuits/src/provider.rs`).
* **Rescue parameters** are taken from the winterfell examples; their security claims were not
  checked here. Proven (not conjectured) STARK security was not computed.
* **Third-party funding.** The depositor derives the note from its own stealth key. A funder who
  pays credits to someone else's meta-address would learn the shared secret; that flow is not
  designed here.
* **Network privacy.** IP addresses, timing and request contents are out of scope.
* **Client (part 2) limits:**
  * The funding account that pays the stealth address is visible on chain next to the deposit.
    Funding privacy (who pays for credits) is not addressed.
  * The client works with the ETH vault only; the test asset vault has no client path.
  * Deposits from the CLI and the tests use anvil's unlocked development accounts as funders. No
    wallet or hardware key integration.
  * No reorg handling: sync trusts blocks up to head. On a real chain it should stay some blocks
    behind head and handle removed logs.
  * Restore cannot see spent but unsettled slots, and it loses per-epoch rate state; both are
    recovered only through provider rejections, and each such rejection shows the provider a
    nullifier it has seen before. A credit slot given back after a rejected request is reused
    later, so the provider can link the rejected request to the later one.
  * The settled-slot probe stops after 8 consecutive unsettled slots; a larger gap would make the
    client retry old slots (the provider rejects them, no loss).
  * The envelope reveals the denomination (credits), the tree root and the epoch. Notes of the same
    denomination form the anonymity set; with few deposits it is small.
  * Secrets in memory are cleared on a best-effort basis only (`zeroize` on buffers; the decrypted
    state struct and the keys struct are not zeroized).
  * The state file is encrypted with a key derived from the seed alone; there is no separate
    passphrase, so anyone holding the seed can read it (the seed can restore everything anyway).
  * The settled-slot probe at restore sends this client's own credit nullifiers to the RPC node
    in `eth_call`s, so a third-party RPC node could link them. Restore against a node you run.
  * The client trusts the RPC node for log completeness beyond the keccak root and size checks,
    and the JSON-RPC client speaks plain HTTP only (meant for a local node).
* **Server verifier, concurrent replay at the provider, restart safety, end-to-end benchmark**: part 3.
* **Root expiry, provider key rotation, fee handling, upgradeability**: not implemented.
* **Review.** No external security review. Slither output was triaged in the task report.

## References used (read only)

* erc8441-ts, commit e71f3cad4ee93c942022737ea3a4868c0957efa6: ERC-8441 scheme 3 behaviour and the
  12 known-answer vectors in `fixtures/erc8441-scheme3-known-answers.json` (field `announcedKey` is
  `epk || ct`).
* winterfell, tag v0.13.1, commit 2f78ee9bf667a561bdfcdfa68668d0f9b18b8315: Rescue round function
  and constants in `circuits/src/rescue.rs` (MIT), crates 0.13.1 from crates.io.
