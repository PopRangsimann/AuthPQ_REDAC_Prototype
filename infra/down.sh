#!/bin/sh
# Copy the results back, then destroy every AWS resource of infra/main.tf.
# Usage: sh infra/down.sh   (FORCE=1 destroys even if the copy fails)
. infra/common.sh
if ! sh infra/fetch.sh; then
  [ "${FORCE:-0}" = 1 ] || { echo "down: results not fetched; nothing destroyed (FORCE=1 to destroy anyway)" >&2; exit 1; }
fi
terraform -chdir=infra destroy -input=false -auto-approve
rm -f infra/cluster.auto.tfvars
