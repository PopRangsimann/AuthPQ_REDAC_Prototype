#!/bin/sh
# Print the validators' logs (since the last reset) with timestamps: sh deploy/besu/logs.sh
set -eu
NODE1_PUB=x docker compose -f deploy/compose/besu.yml logs --no-color --timestamps
