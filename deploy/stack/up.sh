#!/bin/sh
# Build the image, start a fresh Besu network and the whole stack: sh deploy/stack/up.sh
set -eu
NODE1_PUB=$(sed 's/^0x//' deploy/besu/network/node1/key.pub)
export NODE1_PUB
F="-f deploy/compose/besu.yml -f deploy/compose/stack.yml"
docker build -f deploy/docker/Dockerfile -t authpq-redac:dev .
docker compose $F --profile smoke down -v --remove-orphans >/dev/null 2>&1 || true
docker compose $F up -d
