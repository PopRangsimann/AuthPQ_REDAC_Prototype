#!/bin/sh
# Copy the EC2 results back to this computer (results/ec2/). Usage: sh infra/fetch.sh
. infra/common.sh
mkdir -p results/ec2
rsync -az -e "$ADMIN_SSH" "$(ip orchestrator):$REPO/results/ec2/" results/ec2/
echo "fetched into results/ec2/"
