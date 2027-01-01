#!/usr/bin/env bash
# Measures full transaction gas (receipt gasUsed, intrinsic and calldata cost included) for
# deposit and exit on a local anvil node. No external RPC, no real key: anvil's unlocked dev
# account sends, and the provider key is generated fresh for this run and never written to disk.
# Author: Sirius (@siriusthemaster)
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${PORT:-8547}"
RPC="http://127.0.0.1:${PORT}"
FIX=fixtures/vault-vectors.json

anvil --port "$PORT" --chain-id 31337 --silent &
ANVIL=$!
trap 'kill $ANVIL 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.1; done

FROM=$(cast rpc --rpc-url "$RPC" eth_accounts | jq -r '.[0]')
PK=0x$(openssl rand -hex 32)
PROVIDER=$(cast wallet address "$PK")

deploy() { forge create --rpc-url "$RPC" --unlocked --from "$FROM" --broadcast "$@" 2>/dev/null | awk '/Deployed to/ {print $3}'; }
gas() { jq -r '.gasUsed' | xargs printf '%d\n'; }

VAULT=$(deploy contracts/src/CreditVault.sol:CreditVault --constructor-args 0x0000000000000000000000000000000000000000 "$PROVIDER" 100000000000000 "[100,1000,10000]")
ASSET=$(deploy contracts/src/TestAsset.sol:TestAsset)
AVAULT=$(deploy contracts/src/CreditVault.sol:CreditVault --constructor-args "$ASSET" "$PROVIDER" 10000000000000000 "[100,1000,10000]")

c() { jq -r ".commitments[$1]" $FIX; }
sa() { jq -r ".stealthAddresses[$1]" $FIX; }
ak() { jq -r ".announcedKeys[$1]" $FIX; }
md() { printf '0x%02x00' "$(jq -r ".viewTags[$1]" $FIX)"; }
SIG="deposit(uint8,bytes32,address,bytes,bytes)"

echo "chain 31337 (local anvil), vault $VAULT"
for i in 0 1 2 3; do
  g=$(cast send --rpc-url "$RPC" --unlocked --from "$FROM" --json --value 0.01ether "$VAULT" "$SIG" 0 "$(c $i)" "$(sa $i)" "$(ak $i)" "$(md $i)" | gas)
  echo "tx gasUsed deposit ETH denomination 0 leaf $i: $g"
done
g=$(cast send --rpc-url "$RPC" --unlocked --from "$FROM" --json --value 0.1ether "$VAULT" "$SIG" 1 "$(c 4)" "$(sa 4)" "$(ak 4)" "$(md 4)" | gas)
echo "tx gasUsed deposit ETH denomination 1 leaf 0: $g"

cast send --rpc-url "$RPC" --unlocked --from "$FROM" "$ASSET" "mint(address,uint256)" "$FROM" 100000000000000000000 >/dev/null
cast send --rpc-url "$RPC" --unlocked --from "$FROM" "$ASSET" "approve(address,uint256)" "$AVAULT" 100000000000000000000 >/dev/null
for i in 0 1; do
  g=$(cast send --rpc-url "$RPC" --unlocked --from "$FROM" --json "$AVAULT" "$SIG" 0 "$(c $i)" "$(sa $i)" "$(ak $i)" "$(md $i)" | gas)
  echo "tx gasUsed deposit asset denomination 0 leaf $i: $g"
done

exit_tx() {
  local vault=$1 en=$2 refund=$3 to=$4
  local dl=99999999999
  local digest sig r s v
  digest=$(cast call --rpc-url "$RPC" "$vault" "exitDigest(uint8,bytes32,uint32,address,uint256)(bytes32)" 0 "$en" "$refund" "$to" "$dl")
  sig=$(cast wallet sign --no-hash --private-key "$PK" "$digest")
  r=0x${sig:2:64}; s=0x${sig:66:64}; v=$((16#${sig:130:2}))
  cast send --rpc-url "$RPC" --unlocked --from "$FROM" --json "$vault" \
    "exit(uint8,bytes32,uint32,address,uint256,uint8,bytes32,bytes32)" 0 "$en" "$refund" "$to" "$dl" "$v" "$r" "$s" | gas
}
echo "tx gasUsed exit ETH (recipient is a new account): $(exit_tx "$VAULT" 0x$(printf '%064x' 1) 60 0x00000000000000000000000000000000000b0b01)"
echo "tx gasUsed exit ETH (recipient already funded): $(exit_tx "$VAULT" 0x$(printf '%064x' 2) 60 "$FROM")"
echo "tx gasUsed exit asset: $(exit_tx "$AVAULT" 0x$(printf '%064x' 3) 60 0x00000000000000000000000000000000000b0b02)"
