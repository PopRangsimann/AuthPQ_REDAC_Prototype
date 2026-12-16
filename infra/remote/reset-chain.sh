#!/bin/sh
# Start a fresh chain (empty genesis) on the four validator hosts: the runner's -reset command
# on EC2 (the counterpart of deploy/besu/up.sh). Run from the repository root on the orchestrator.
set -eu
. infra/remote/hosts.sh
NODE1_PUB=$(sed 's/^0x//' deploy/besu/network/node1/key.pub)
set -- $VALIDATORS
BOOT=$1
for ip in $VALIDATORS; do
  $SSH "$ip" "docker rm -f besu >/dev/null 2>&1 || true" &
done
wait
for ip in $VALIDATORS; do
  boot=""
  [ "$ip" = "$BOOT" ] || boot="--bootnodes=enode://$NODE1_PUB@$BOOT:30303"
  $SSH "$ip" "docker run -d --name besu --network host --cpuset-cpus=$BESU_CPUS \
    -v \$HOME/besu-network:/network:ro $BESU_IMAGE \
    --node-private-key-file=/network/key --genesis-file=/network/genesis.json \
    --data-path=/opt/besu/data --min-gas-price=0 \
    --rpc-http-enabled --rpc-http-host=0.0.0.0 --rpc-http-api=ETH,NET,QBFT,WEB3,TXPOOL \
    --host-allowlist=* --rpc-ws-enabled --rpc-ws-host=0.0.0.0 --rpc-ws-api=ETH,NET,QBFT,WEB3 \
    --profile=ENTERPRISE --p2p-host=$ip $boot >/dev/null"
done
