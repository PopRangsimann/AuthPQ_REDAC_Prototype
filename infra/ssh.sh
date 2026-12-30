#!/bin/sh
# Open a shell on a host: sh infra/ssh.sh orchestrator|validator1..4|members1..2 [command]
. infra/common.sh
h=$1; shift
exec $ADMIN_SSH "$(ip "$h")" "$@"
