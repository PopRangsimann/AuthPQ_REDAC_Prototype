#!/bin/sh
# Exit 0 once every worker host can take a run: reachable with the cluster key (authorized by
# infra/setup.sh), its first boot done, and each validator holding this orchestrator's current
# network files (written by infra/remote/prepare.sh, which runs again whenever infra/watch.sh
# replaces a host). Otherwise print the first host that is not ready and exit 1.
# The runner's -hosts-ready command (infra/remote/sweep.sh), and sweep.sh's wait before each
# attempt. Usage (repository root, on the orchestrator): sh infra/remote/hosts-ready.sh
set -u
. infra/remote/hosts.sh
i=1
for v in $VALIDATORS; do
  want=$(cat deploy/besu/network/genesis.json "deploy/besu/network/node$i/key" 2>/dev/null | sha256sum | cut -d' ' -f1)
  got=$($SSH "$v" 'test -f /var/lib/authpq-ready && cat besu-network/genesis.json besu-network/key | sha256sum' </dev/null 2>/dev/null | cut -d' ' -f1)
  [ "$got" = "$want" ] || { echo "validator $v not ready"; exit 1; }
  i=$((i + 1))
done
for h in $MEMBER_HOSTS; do
  $SSH "$h" 'test -f /var/lib/authpq-ready' </dev/null 2>/dev/null || { echo "member host $h not ready"; exit 1; }
done
