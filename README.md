# zkapi-stealth-credits

Anonymous prepaid API credits for AI agents. An agent pays for credits with an ERC-8441 stealth
payment and spends them with rate-limit nullifiers, with the goal that the provider cannot link
requests to each other or to the deposit. Credits are prepaid API usage units for one provider;
the project creates no transferable asset.

Related work: the private AI proxy and zkAPI work by Vitalik Buterin and others,
<https://ethresear.ch/t/zk-api-usage-credits-llms-and-beyond/24104> and
<https://blog.ethereum.org/2026/10/01/introducing-zkapi>.

Author: Sirius (@siriusthemaster). License: MIT.

Status: parts 1 to 3 of 3 (credit vault contracts and proof circuit; agent client and CLI;
server verifier, end-to-end tests and benchmark).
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
| `server/` | Rust crate `credit-server`: HTTP verifier, durable nullifier store, exit vouchers, settlement, `zkcredit-server`, `zkcredit-e2e-bench` |
| `server/tests/` | anvil tests: two-agent end to end, linkage, tampering, concurrent replay and rate limit, epoch, audience, restart and SIGKILL |
| `bench/e2e-results.txt` | output of the last `scripts/bench-e2e.sh` run |
| `scripts/ef_clean_scan.py` | content scan, must pass before every commit |
| `scripts/measure-gas-anvil.sh` | full transaction gas on a local anvil node |
| `scripts/client-cli-anvil.sh` | CLI walk-through on a local anvil node |
| `scripts/bench-e2e.sh` | end-to-end gas, latency and throughput benchmark on a local anvil node |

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

## Server verifier (part 3)

`server/` is what the provider runs: `credit_server::Handle::start(Config)` or the binary
`zkcredit-server`. Plain HTTP/1.1 on std threads, one request per connection, three routes:

* `GET /v1/params`: audience name, rate limit, current epoch, epoch length, chain id, vault.
* `POST /v1/spend`: JSON `{envelope, request, pad}`. The server checks mode, domain, rate limit,
  audience, that the epoch is the current one (server clock, `epoch = now / epoch_seconds`), that
  the envelope binds this request body, and that the root is a root the tree of that denomination
  had (rebuilt with Rescue nodes from `CreditDeposited` logs and checked against the vault's keccak
  root; an unknown root triggers one chain read shared by concurrent requests, and when that
  shared read fails every request that waited on it gets `Unavailable`, never `UnknownRoot`). A refresh builds
  the new leaves into private copies of the trees, checks size and keccak root of every
  denomination with `eth_call`s pinned to the block the logs were read up to, and only then
  publishes the new roots; a failed chain read answers `Unavailable` (503), publishes nothing and
  the next refresh starts from the same block. Used nullifiers are
  rejected before the STARK is verified; after verification both nullifiers are claimed in one
  critical section, written and synced, and only then the API call runs and the answer is sent.
  A rejected request consumes nothing. The API itself is a stand-in (length and SHA-256 of the
  request body).
* `POST /v1/exit`: exit proof plus `{recipient, deadline}` in the bound request body. The server
  counts the note's used credit slots, burns the rest in the same atomic, durable step and signs an
  EIP-712 voucher. Before anything is burned the deadline must lie between 600 s and 7 days after
  the later of the server clock and the latest block timestamp (the vault checks the deadline
  against the block timestamp), so a voucher cannot expire before it can be submitted. The digest is computed locally (the test checks it equals `exitDigest` of the
  vault), so the RPC node cannot choose what the provider signs. The server refuses to start with
  a provider key whose address is not the vault's `provider()`, so it can never burn an exit for a
  voucher the vault would reject.

The API request travels as a JSON string and must be valid UTF-8; the client refuses any other
body before sending (changing it would break the digest bound in the proof).

Rate limit: a rate nullifier is a function of `(nk, audience, epoch, rate_slot)` with
`rate_slot < rate_limit` enforced in the proof, so at most `rate_limit` requests per note and epoch
can find a fresh rate nullifier. The check and insert of both nullifiers is a single critical
section, so this holds across concurrent requests (tested with 32 identical and with 12 competing
requests sent at once). Rate nullifiers of past epochs are dropped from memory.

Store (`server/src/store.rs`): append-only `nullifiers.log` holding only nullifiers, epochs and
the vault identity. A 44-byte header binds the file to one chain id and vault address; a store
created for another vault or chain is refused at start, so its nullifiers can never be settled on
the wrong vault. Each record has a 4-byte SHA-256 check over length and kind and an 8-byte SHA-256
check over length, kind and payload. Group commit: concurrent requests share one `write` plus
`sync_data` (the installed Rust std source implements it with `F_FULLFSYNC` on macOS). On start
the log is replayed. Only an incomplete last record is cut off (a record head shorter than 9
bytes, or a valid head whose body runs past the end of the file, that is a write that was never
synced and never answered). A bad head check (for example a corrupted length), or a complete
record with a bad check value, stops the start even when it is the last record: the log is never
shortened silently, an operator has to look at it. An exclusive `flock` keeps a second server off
the same store. Settlement (`Handle::settle`) publishes credit nullifiers with `recordSpends` only
once their record is synced, signed with the provider key, skips any already on chain and records
them as settled; after a failed write the store refuses settlement and every request.

Client exit: `prove_exit` marks the note `closed` in the encrypted local state before proving.
A closed note is never reserved again and a reservation released later does not give a slot back;
if the closed state cannot be saved, or the exit proof cannot be built, the note is reopened as it
was (in memory and on disk).

The server refuses to start with a rate limit outside `1..=65536` (the range the proof checks);
the binary refuses a `--rate-limit` that does not fit a `u32`. Request heads longer than 16 KiB
(terminator included) are refused, also when one read crosses the limit.

Logs: one line per request with route, status, rejection code, denomination size and timings.
No peer address or port, no header value, nullifier, root or request content. The client sends
only `Host`, `Content-Type`, `Content-Length` and `Connection: close`, on a fresh connection per
request, and pads the JSON body with zeros to a multiple of 32,768 bytes so the body length does
not follow the proof size.

The provider key comes from `ZKCREDIT_PROVIDER_KEY` (hex) and is never printed or written. In
tests and the benchmark it is a fresh random key per run.

## Run

```
python3 scripts/ef_clean_scan.py                     # content scan
forge build && forge test                            # unit tests and invariants
cargo test --workspace --release && cargo test --workspace   # STARK, stealth, client (anvil), release and debug
./scripts/measure-gas-anvil.sh                       # gas on local anvil
./scripts/client-cli-anvil.sh                        # CLI walk-through on local anvil
./target/release/zkcredit-bench 50 1000              # client proving time, proof size, memory
./scripts/bench-e2e.sh 256 50                        # end-to-end gas, latency, throughput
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

## Measured numbers (part 3)

`./scripts/bench-e2e.sh 256 50` on 1 Jan 2027, Apple M2 (8 cores), rustc 1.100.1, anvil and forge
1.10.1, release build, local anvil chain 31337 only; full output in `bench/e2e-results.txt`. The
machine was shared with other jobs (load average 15 to 44 on 8 cores during the run), so latencies
are upper-side and throughput is lower-side; rerun on an idle machine before quoting them. These
numbers are from the run after the review fixes (store format with header and head checks,
block-pinned root checks); the first run, under load average 57 to 80, had higher latencies (for
example a verify median of 0.71 ms against 0.37 ms here).

Gas (receipt `gasUsed`, full transaction). Deposits are sent by the agent's one-time stealth
address through `Client::deposit`; the exit is submitted with a voucher returned by the server:

| operation | gasUsed |
|---|---|
| deposit 1,000 credits, leaves 0, 1, 2, 3 | 178,152 / 128,787 / 111,723 / 130,782 |
| deposit 100 credits, leaf 0 of its tree | 160,975 |
| exit (withdrawal), recipient is a new account | 95,516 |
| exit (withdrawal), recipient already funded | 70,524 |
| `recordSpends` with 1 nullifier | 61,358 |
| `recordSpends` with 100 nullifiers | 2,350,304 (23,503 per nullifier) |

Deposit gas differs by a few dozen between runs because the commitment and announcement bytes are
random (zero bytes are cheaper calldata).

Client proving (reserve, witness, STARK prove; one thread, 50 proofs): median 38.6 ms, p95
47.9 ms, min 33.7 ms, max 55.1 ms. Proofs 32,445 to 35,360 bytes; padded HTTP body 98,304 bytes.
Both agents proving on 8 threads: 114.7 proofs per second.

Server, 256 valid spends per concurrency level over HTTP on localhost, each level against a fresh
store (the same 256 envelopes every time), 8 server threads. Verify is the STARK verification
only; claim is the atomic nullifier claim including the synced write; handler is the whole request
on the server; client is the round trip seen by the agent.

| client threads | req/s | client p50 / p95 ms | verify p50 / p95 ms | claim p50 / p95 ms | handler p50 / p95 ms |
|---|---|---|---|---|---|
| 1 | 285 | 3.97 / 4.27 | 0.37 / 0.39 | 2.90 / 3.15 | 3.68 / 3.93 |
| 2 | 414 | 5.79 / 6.08 | 0.37 / 0.40 | 4.65 / 5.04 | 5.48 / 5.81 |
| 4 | 777 | 5.95 / 6.17 | 0.37 / 0.59 | 4.63 / 5.02 | 5.56 / 5.80 |
| 8 | 1,486 | 5.92 / 6.32 | 0.38 / 0.75 | 4.19 / 4.93 | 5.41 / 5.87 |
| 16 | 1,244 | 12.63 / 16.04 | 0.38 / 0.65 | 5.26 / 8.21 | 6.26 / 8.97 |
| 32 | 1,169 | 25.88 / 35.09 | 0.41 / 0.79 | 5.15 / 10.72 | 6.25 / 11.68 |

The synced write dominates a request (about 2.9 ms of 3.7 ms at one client); group commit lets
throughput grow with concurrency up to the 8 server threads. Replay storm: 512 requests (every
valid spend twice) from 16 threads in 0.20 s, exactly 256 accepted and 256 rejected. An exit
request (Rescue hashing of all 1,000 slot nullifiers, durable burn, signature) took 75 to 85 ms at
the server.

Tests: 25 new Rust tests in `server/` (18 integration tests, 6 store unit tests, 1 HTTP parser
unit test; 55 Rust tests in total, release and debug builds, all passing); 17 Foundry tests
unchanged. The benchmark numbers above were measured before the second review round (exit
deadline margin, shared refresh errors, rate limit and header checks); those changes are not on
the spend path that was measured, the benchmark was not rerun.

| test | checks |
|---|---|
| `two_agents_deposit_spend_settle_exit` | server starts before any deposit; two agents deposit by stealth payment, 6 interleaved requests over HTTP accepted; settlement publishes the 6 nullifiers (all `creditNullifierUsed`, vault pays exactly 6 credits); agent A exits, voucher refunds 5 of 8, local EIP-712 digest equals the vault's, exit paid to a fresh recipient; exit replay refused by server and vault; burned slot refused; B hits its rate limit, continues in the next epoch, settlement of 2 more |
| `server_sees_no_deposit_link_and_no_stable_identifier` | all request heads, bodies, JSON fields, log lines and the store file searched for seed, meta-address, stealth address, funding account, one-time key, nk, s, commitment and credit key of both agents (hex and decimal): none found; no value repeats across two requests of one agent unless the other agent sends it too; only public fields are shared; exactly 4 headers; bodies padded; spend key all zero; log has no peer address or port and no request value |
| `tampered_proofs_and_inputs` | 7 flipped proof positions, truncated proof, changed nullifiers, changed denomination, changed mode, non-canonical field element, other body, garbage JSON, unknown route: all refused, nothing consumed, the original is then accepted once |
| `replay_under_concurrency` | 3 rounds of 32 identical requests released by a barrier: exactly 1 accepted each, the rest `CreditSlotUsed` |
| `rate_limit_under_concurrency` | limit 2: 12 requests with distinct credit slots on rate slots 0 and 1 at once, exactly 2 accepted and 10 `RateSlotUsed`; rate slot 2 does not prove; next epoch again exactly 2 |
| `expired_epoch` | proof of the previous epoch and of a future epoch refused (`WrongEpoch`); the client gives the slots back and succeeds with fresh parameters, one credit used |
| `wrong_audience_vault_and_rate_limit` | other audience `WrongAudience`, rewritten audience `BadProof`, other rate limit `WrongRateLimit`, note of another vault `WrongDomain`, nothing consumed |
| `nullifiers_survive_restart_and_torn_tail` | second server on the same store refused; after restart every earlier request is `CreditSlotUsed` and a used rate slot `RateSlotUsed`; a torn tail is cut off and replays stay refused; a corrupted middle record stops the start |
| `nullifiers_survive_sigkill_of_server_process` | `zkcredit-server` process killed with SIGKILL after 3 accepted requests; the restarted process refuses all 3 and accepts a new one |
| `provider_key_that_the_vault_does_not_accept_is_refused_at_start` | a valid key that is not the vault's `provider()` stops the start; the right key starts |
| `store_of_another_vault_is_refused` | a store with an unsettled spend of vault 1 is refused for vault 2 (same provider, same chain); vault 1 still opens it |
| `failed_root_refresh_publishes_nothing_and_recovers` | RPC proxy fails the block-pinned vault views: a spend on a new root gets `Unavailable` twice, nothing consumed, the root is not accepted; once the node answers, the same spend is accepted |
| `exit_is_not_reopened_by_an_outstanding_reservation` | reservation in flight, exit proved, reservation released: the note stays closed (also after reopening the client), a second exit is refused locally, the late spend is `CreditSlotUsed` after the exit |
| `non_utf8_request_body_is_refused_before_sending` | a non-UTF-8 API body is refused by the client, nothing reaches the server |
| `concurrent_requests_sharing_a_failed_refresh_all_get_unavailable` | 3 rounds of 8 requests on a new root released by a barrier while the vault views fail: every one `Unavailable`, none `UnknownRoot`, nothing consumed; all accepted once the node answers (fails when the shared failure is reported as `Ok`) |
| `exit_deadline_too_close_is_refused_before_anything_is_burned` | deadlines 1 s ahead, just under the 600 s margin, beyond 7 days, and ahead of a lagging server clock but behind the block timestamp: all refused, no exit recorded, no slot burned; a deadline 1 h ahead is accepted and the voucher pays on chain |
| `failed_save_of_the_exit_state_leaves_the_note_open` | state directory read only: `prove_exit` fails and the note keeps its 8 credits in memory; once writable the exit succeeds and a reopened client sees the note closed |
| `rate_limit_outside_the_proof_range_is_refused_at_start` | rate limits 0, 65,537 and `u32::MAX` refused at start; 1 and 65,536 start |
| `header_limit_holds_when_one_read_crosses_it` (unit) | a head of exactly 16 KiB is parsed; 16 KiB + 1 and 16 KiB + 100 sent in one write together with the terminator, and 48 KiB without a terminator, are refused |
| store unit tests (6) | replay; store of another vault or chain refused; torn body with valid head cut off; corrupted length of the first record stops the open and leaves the file as it was; bad checksum of the last complete record stops the open; settlement sees only synced spends and nothing after a failed write |

A mutation check (the server temporarily logging the peer address) made the linkage test fail as
intended; the change was reverted.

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
* **Server (part 3) limits:**
  * The linkage test covers what the server receives and keeps at the HTTP and application layer.
    It does not make the proofs zero knowledge (see the first point), and it does not cover the
    network layer: the peer IP address and port are visible to the server (not logged), and
    request timing, the API request contents, the denomination, the root and the epoch are
    visible by design. A root used by only one client (for example one proved right after its
    own deposit) narrows the anonymity set; clients should prove against a root many notes share.
  * Plain HTTP without TLS, one request per connection, no keep-alive; a fixed thread pool with a
    10 s read timeout, so slow clients can tie up workers. No request authentication beyond the
    proof, no DoS protection (each unknown root costs one chain read, each proof one verification).
  * The rate limit is per note (the rate nullifier uses the note's `nk`): an agent holding several
    notes of one denomination gets `rate_limit` requests per epoch for each of them.
  * One epoch is accepted at a time: a request proved just before an epoch boundary is refused
    and must be proved again.
  * If the answer to an exit is lost, the exit is spent at the provider (`ExitKeyUsed`) and the
    voucher is not stored for a retry; re-issuing vouchers is not implemented. Exit vouchers are
    valid for 600 s to 7 days; the margin assumes the voucher is submitted within 10 minutes.
  * The API call runs after the credit is claimed; a failed upstream call is not refunded.
  * The store keeps all credit nullifiers in memory and in one log file without compaction.
  * Chain reorganisations are not handled; the server trusts the RPC node for logs (checked
    against the vault's keccak root and size) and is meant to run next to its own node.
  * Settlement is a manual call or a timer in the binary; batching policy and fee handling are not
    tuned.
  * Measured on a shared laptop under load; no measurements on server hardware or on a real
    network.
* **Root expiry, provider key rotation, fee handling, upgradeability**: not implemented.
* **Review.** No external security review. Slither output was triaged in the task report.

## References used (read only)

* erc8441-ts, commit e71f3cad4ee93c942022737ea3a4868c0957efa6: ERC-8441 scheme 3 behaviour and the
  12 known-answer vectors in `fixtures/erc8441-scheme3-known-answers.json` (field `announcedKey` is
  `epk || ct`).
* winterfell, tag v0.13.1, commit 2f78ee9bf667a561bdfcdfa68668d0f9b18b8315: Rescue round function
  and constants in `circuits/src/rescue.rs` (MIT), crates 0.13.1 from crates.io.
