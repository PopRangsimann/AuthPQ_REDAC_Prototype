#!/bin/sh
# Stop the stack and the Besu network and delete their volumes: sh deploy/stack/down.sh
set -eu
NODE1_PUB=$(sed 's/^0x//' deploy/besu/network/node1/key.pub)
export NODE1_PUB
docker compose -f deploy/compose/besu.yml -f deploy/compose/stack.yml --profile smoke down -v --remove-orphans
