#!/usr/bin/env bash
# CLI walk-through on a local anvil node: deploy a vault, deposit through a stealth payment, mine
# more than 2,000 blocks, prove and verify a request, delete the local state, restore from the
# seed alone, and check that a foreign seed finds nothing. Seeds are fresh random disposable
# values held only in this shell's environment. No external RPC.
# Author: Sirius (@siriusthemaster)
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${PORT:-8548}"
RPC="http://127.0.0.1:${PORT}"
WORK=$(mktemp -d)
BIN=target/release/zkcredit

anvil --port "$PORT" --chain-id 31337 --silent &
ANVIL=$!
trap 'kill $ANVIL 2>/dev/null || true; rm -rf "$WORK"' EXIT
for _ in $(seq 1 50); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.1; done

forge build >/dev/null 2>&1
cargo build --release --bin zkcredit >/dev/null 2>&1
ACC=($(cast rpc --rpc-url "$RPC" eth_accounts | jq -r '.[]'))
VAULT=$($BIN deploy-local --rpc "$RPC" --from "${ACC[0]}" --provider "${ACC[1]}" --credits 4,8,100 \
  --bytecode contracts/out/CreditVault.sol/CreditVault.json)
echo "vault $VAULT"
ZKCREDIT_SEED=$($BIN keygen 2>/dev/null)
export ZKCREDIT_SEED
C=(--rpc "$RPC" --vault "$VAULT" --state "$WORK/state")

$BIN deposit "${C[@]}" --denomination 0 --funder "${ACC[0]}"
cast rpc --rpc-url "$RPC" anvil_mine 0x7d0 >/dev/null
$BIN deposit "${C[@]}" --denomination 1 --funder "${ACC[0]}"
cast rpc --rpc-url "$RPC" anvil_mine 0x64 >/dev/null
$BIN sync "${C[@]}"
$BIN balance "${C[@]}"

printf '{"model":"any","prompt":"hello"}' > "$WORK/body.json"
P=(--audience api.example/v1/chat --epoch 1 --rate-limit 4)
/usr/bin/time -l $BIN prove "${C[@]}" "${P[@]}" --body "$WORK/body.json" --out "$WORK/env.json" 2> "$WORK/time.txt"
grep -E 'proof|maximum resident|peak memory' "$WORK/time.txt" | sed 's/^ *//'
$BIN verify --rpc "$RPC" --vault "$VAULT" "${P[@]}" --envelope "$WORK/env.json" --body "$WORK/body.json"

# The state file holds no plaintext secret.
if grep -q -a -i -e "${ZKCREDIT_SEED:0:64}" -e stealth_key -e next_slot "$WORK/state/state.bin"; then
  echo "FAIL: plaintext in state file"; exit 1
fi
echo "state file: $(wc -c < "$WORK/state/state.bin") bytes, encrypted"

# Restore from the seed alone on empty local state.
rm -rf "$WORK/state"
echo "head block $(cast block-number --rpc-url "$RPC"), local state deleted"
$BIN sync "${C[@]}"
$BIN balance "${C[@]}"

# Foreign seed: finds no note, cannot prove.
ZKCREDIT_SEED=$($BIN keygen 2>/dev/null) $BIN sync --rpc "$RPC" --vault "$VAULT" --state "$WORK/foreign"
if ZKCREDIT_SEED=$($BIN keygen 2>/dev/null) $BIN prove --rpc "$RPC" --vault "$VAULT" --state "$WORK/foreign2" "${P[@]}" --body "$WORK/body.json" 2>"$WORK/err.txt"; then
  echo "FAIL: foreign seed proved"; exit 1
fi
echo "foreign seed: $(cat "$WORK/err.txt")"
echo "cli walk-through: PASS"
