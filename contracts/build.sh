#!/bin/sh
# Compile BatchRegistry with a pinned solc; the ABI and bytecode are committed so that no run
# needs the compiler (plan §1.2). Usage (from the repository root): sh contracts/build.sh
# EVM version london: the genesis enables London only (deploy/besu/qbft-config.json).
set -eu
SOLC_IMAGE=ethereum/solc:0.8.28
docker run --rm --platform linux/amd64 -v "$(pwd)/contracts:/src" "$SOLC_IMAGE" \
  --optimize --evm-version london --abi --bin --overwrite -o /src/build /src/BatchRegistry.sol
docker image inspect "$SOLC_IMAGE" --format 'solc image: {{.Id}}' > contracts/build/SOLC_IMAGE
ls -la contracts/build
