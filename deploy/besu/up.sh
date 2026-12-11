#!/bin/sh
# Start (or restart from an empty chain) the 4-validator network: sh deploy/besu/up.sh
set -eu
NODE1_PUB=$(sed 's/^0x//' deploy/besu/network/node1/key.pub)
export NODE1_PUB
docker compose -f deploy/compose/besu.yml down -v --remove-orphans >/dev/null 2>&1 || true
docker compose -f deploy/compose/besu.yml up -d
