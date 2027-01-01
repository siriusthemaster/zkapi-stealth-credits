#!/usr/bin/env bash
# Reproducible end-to-end benchmark on a throwaway local anvil node: deposit, settlement and
# exit gas, client proving latency, server verification latency (median and p95) and HTTP
# throughput at concurrency 1 to 32. Writes bench/e2e-results.txt. No external RPC, fresh
# random test keys only.
# Usage: scripts/bench-e2e.sh [POOL=256] [PROVE_SAMPLES=50]
# Author: Sirius (@siriusthemaster)
set -euo pipefail
cd "$(dirname "$0")/.."
POOL="${1:-256}"
SAMPLES="${2:-50}"
OUT=bench/e2e-results.txt
forge build >/dev/null 2>&1
cargo build --release -p credit-server --bin zkcredit-e2e-bench 2>/dev/null
{
  echo "date: $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo "machine: $(sysctl -n machdep.cpu.brand_string 2>/dev/null || uname -m), $(getconf _NPROCESSORS_ONLN) cpus, $(uname -s) $(uname -r)"
  echo "toolchain: $(rustc --version), $(anvil --version | head -1), $(forge --version | head -1)"
  echo "load average before run: $(uptime | sed 's/.*load averages*: //')"
  echo "command: ./target/release/zkcredit-e2e-bench $POOL $SAMPLES"
  echo
  ./target/release/zkcredit-e2e-bench "$POOL" "$SAMPLES"
  echo
  echo "load average after run: $(uptime | sed 's/.*load averages*: //')"
} | tee "$OUT"
