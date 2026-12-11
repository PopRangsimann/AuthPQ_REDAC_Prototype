#!/bin/sh
# Functional check of the running stack (not a measurement): sh deploy/stack/smoke.sh
set -eu
NODE1_PUB=$(sed 's/^0x//' deploy/besu/network/node1/key.pub)
export NODE1_PUB
docker compose -f deploy/compose/besu.yml -f deploy/compose/stack.yml --profile smoke run --rm smoke
