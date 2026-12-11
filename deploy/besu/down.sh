#!/bin/sh
# Stop the network and delete its chain data: sh deploy/besu/down.sh
set -eu
NODE1_PUB=x docker compose -f deploy/compose/besu.yml down -v --remove-orphans
