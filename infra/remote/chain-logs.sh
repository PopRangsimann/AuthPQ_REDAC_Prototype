#!/bin/sh
# Print the validators' logs since the last reset, with timestamps: the runner's -chain-logs
# command on EC2 (the counterpart of deploy/besu/logs.sh).
set -eu
. infra/remote/hosts.sh
i=1
for ip in $VALIDATORS; do
  $SSH "$ip" "docker logs --timestamps besu 2>&1" | sed "s/^/node$i | /"
  i=$((i + 1))
done
