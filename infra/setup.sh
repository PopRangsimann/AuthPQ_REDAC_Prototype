#!/bin/sh
# Prepare a fresh cluster: wait for first boot, copy the repository to the orchestrator, give it
# a cluster key, generate the Besu network and give each validator its key, and record the
# hosts (instance type, CPUs, clock sync). Usage: sh infra/setup.sh   (after infra/up.sh)
. infra/common.sh
for h in $all_hosts; do
  a=$(ip "$h")
  printf 'waiting for %s (%s)' "$h" "$a"
  t0=$(date +%s)
  until $ADMIN_SSH "$a" test -f /var/lib/authpq-ready 2>/dev/null; do
    # A host that AWS takes back while it is being set up never gets ready.
    [ $(($(date +%s) - t0)) -lt "${READY_WAIT:-600}" ] || { echo " not ready"; echo "setup: gave up on $h" >&2; exit 1; }
    printf .
    sleep 5
  done
  echo " ready"
done
O=$(ip orchestrator)
sh infra/sync.sh
# Cluster key: the orchestrator starts nodes on the other hosts over SSH (internal/orchestrate.Remote).
$ADMIN_SSH "$O" 'test -f ~/.ssh/cluster || ssh-keygen -q -t ed25519 -N "" -C authpq-cluster -f ~/.ssh/cluster'
PUB=$($ADMIN_SSH "$O" cat .ssh/cluster.pub)
for h in $all_hosts; do
  $ADMIN_SSH "$(ip "$h")" "grep -qF '$PUB' .ssh/authorized_keys || echo '$PUB' >> .ssh/authorized_keys"
done
$ADMIN_SSH "$O" "cd $REPO && sh infra/remote/prepare.sh"
echo "setup done; start experiments with: sh infra/run.sh config/experiments/ec2_<name>.json ..."
