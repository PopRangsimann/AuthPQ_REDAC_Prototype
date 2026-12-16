#!/bin/sh
# On the orchestrator (run by infra/setup.sh from the repository root): generate the Besu
# network, give each validator host its key and the genesis, and record every host (instance
# type, CPUs, kernel, Docker, clock sync) in results/ec2/hosts-<time>.txt.
set -eu
. infra/remote/hosts.sh
sh deploy/besu/generate.sh
i=1
for v in $VALIDATORS; do
  $SSH "$v" 'rm -rf besu-network && mkdir -p besu-network' </dev/null
  scp -q -i ~/.ssh/cluster -o BatchMode=yes -o StrictHostKeyChecking=accept-new \
    deploy/besu/network/genesis.json "deploy/besu/network/node$i/key" "ec2-user@$v:besu-network/"
  i=$((i + 1))
done
mkdir -p results/ec2
f=results/ec2/hosts-$(date -u +%Y%m%dT%H%M%SZ).txt
for h in 10.42.1.10 $VALIDATORS $MEMBER_HOSTS; do
  echo "=== $h"
  $SSH "$h" 'TOKEN=$(curl -fsS -X PUT http://169.254.169.254/latest/api/token -H "X-aws-ec2-metadata-token-ttl-seconds: 60");
    for k in instance-type placement/availability-zone placement/group-name ami-id; do
      printf "%s: %s\n" "$k" "$(curl -fsS -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/$k)"; done;
    echo "nproc: $(nproc)"; uname -r; docker version --format "docker {{.Server.Version}}" 2>/dev/null; chronyc tracking' </dev/null || echo "unreachable (not running)"
done > "$f"
echo "recorded $f"
grep -h "Leap status\|System time" "$f"
