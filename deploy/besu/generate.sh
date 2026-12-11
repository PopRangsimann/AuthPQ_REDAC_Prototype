#!/bin/sh
# M4: generate the QBFT genesis and the 4 validator keys with Besu's own tool.
# Usage (from the repository root): sh deploy/besu/generate.sh
# Output: deploy/besu/network/ (genesis.json, node keys) — generated, not committed.
set -eu
BESU_IMAGE=hyperledger/besu:25.6.0
OUT=deploy/besu/network
rm -rf "$OUT"
mkdir -p "$OUT"
# Besu's generator rejects unknown keys, so strip the "_sources" documentation block.
python3 -I -c 'import json,sys; c=json.load(open(sys.argv[1])); c.pop("_sources"); json.dump(c,open(sys.argv[2],"w"),indent=1)' \
  deploy/besu/qbft-config.json "$OUT/qbft-config.json"
docker run --rm -u "$(id -u):$(id -g)" -v "$(pwd)/$OUT:/work" "$BESU_IMAGE" \
  operator generate-blockchain-config --config-file=/work/qbft-config.json --to=/work/generated --private-key-file-name=key
mv "$OUT/generated/genesis.json" "$OUT/genesis.json"
i=1
for d in "$OUT"/generated/keys/*; do
  mkdir -p "$OUT/node$i"
  cp "$d/key" "$d/key.pub" "$OUT/node$i/"
  i=$((i + 1))
done
rm -rf "$OUT/generated" "$OUT/qbft-config.json"
echo "generated: $(ls "$OUT")"
