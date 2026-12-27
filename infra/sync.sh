#!/bin/sh
# Copy the working tree (with .git, so each run records its commit) to the orchestrator;
# results stay where they are on both sides. Usage: sh infra/sync.sh
. infra/common.sh
rsync -az --delete -e "$ADMIN_SSH" \
  --exclude /results/ --exclude /papers/ --exclude /infra/.terraform/ --exclude '/infra/*.tfstate*' \
  --exclude /infra/.ssh/ --exclude /infra/cluster.auto.tfvars --exclude /deploy/besu/network/ --exclude /.venv/ --exclude .DS_Store \
  ./ "$(ip orchestrator):$REPO/"
$ADMIN_SSH "$(ip orchestrator)" "mkdir -p $REPO/results/ec2"
