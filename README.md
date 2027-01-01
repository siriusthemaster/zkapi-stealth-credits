# zkapi-stealth-credits

Anonymous prepaid API credits for AI agents. An agent pays for credits with an ERC-8441 stealth
payment and spends them with rate-limit nullifiers, with the goal that the provider cannot link
requests to each other or to the deposit. Credits are prepaid API usage units for one provider;
the project creates no transferable asset.

Related work: the private AI proxy and zkAPI work by Vitalik Buterin and others,
<https://ethresear.ch/t/zk-api-usage-credits-llms-and-beyond/24104> and
<https://blog.ethereum.org/2026/10/01/introducing-zkapi>.

Author: Sirius (@siriusthemaster). License: MIT.

Status: part 1 of 3 (credit vault contracts and proof circuit). Research code, local only, not
reviewed by a third party. Do not deploy it.

## Layout

| path | what |
|---|---|
| `contracts/src/CreditVault.sol` | vault: denominations, deposit with ERC-8441 announcement, keccak commitment trees, settlement nullifiers, exits |
| `contracts/src/TestAsset.sol` | local ERC-20 test asset (anyone can mint) |
| `contracts/test/` | unit tests, Foundry invariants, a small cheatcode interface (no external test library) |
| `circuits/` | Rust crate `credit-stark`: STARK AIR, prover and verifier (winterfell), Rescue tree, provider state, ERC-8441 scheme 3 |
| `fixtures/` | ERC-8441 known answers (from erc8441-ts) and the Rust to Solidity parity fixture |
| `docs/PROOF-SYSTEM.md` | proof system, trusted setup (none), statement, trace, what is real |
| `scripts/ef_clean_scan.py` | content scan, must pass before every commit |
| `scripts/measure-gas-anvil.sh` | full transaction gas on a local anvil node |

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

## Run

```
python3 scripts/ef_clean_scan.py                     # content scan
forge test                                           # unit tests and invariants
cd circuits && cargo test --release && cargo test    # STARK, stealth, fixture parity (release and debug)
./scripts/measure-gas-anvil.sh                       # gas on local anvil
```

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
* **Client library, encrypted state, seed restore on a live chain, CLI, proving memory**: part 2.
* **Root expiry, provider key rotation, fee handling, upgradeability**: not implemented.
* **Review.** No external security review. Slither output was triaged in the task report.

## References used (read only)

* erc8441-ts, commit e71f3cad4ee93c942022737ea3a4868c0957efa6: ERC-8441 scheme 3 behaviour and the
  12 known-answer vectors in `fixtures/erc8441-scheme3-known-answers.json` (field `announcedKey` is
  `epk || ct`).
* winterfell, tag v0.13.1, commit 2f78ee9bf667a561bdfcdfa68668d0f9b18b8315: Rescue round function
  and constants in `circuits/src/rescue.rs` (MIT), crates 0.13.1 from crates.io.
