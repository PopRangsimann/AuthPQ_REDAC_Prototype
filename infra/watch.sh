#!/bin/sh
# Operator's side (Mac, Linux or WSL) of an unattended EC2 session (started by infra/full.sh). Every few minutes:
#   - if this computer's public IP changed, move the SSH rule to it (only the security group changes);
#   - if a host is gone (a reclaimed spot instance) while the sweep runs, recreate it and set it
#     up again (infra/up.sh + infra/setup.sh); the sweep waits for it (infra/remote/sweep.sh);
#   - once the orchestrator's sweep log ends with a "FULL ..." line (infra/remote/full.sh),
#     copy the results back and destroy every AWS resource (infra/down.sh), then exit.
# Usage (repository root): sh infra/watch.sh
. infra/common.sh
set +e
VARS=infra/cluster.auto.tfvars
PERIOD=${PERIOD:-300} # s between checks; Source: a run lasts ≈ 3 min, so a lost host is noticed within about two runs
log() { echo "$(date -u +%FT%TZ) $*"; }
expected=$(terraform -chdir=infra output -json public_ips | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)))')
redo=0 # 1: the last recreation did not finish, so set the hosts up again even if all run
while :; do
  myip=$(curl -fsS -m 10 https://checkip.amazonaws.com 2>/dev/null)
  if [ -n "$myip" ] && ! grep -q "\"$myip/32\"" "$VARS"; then
    log "this computer's address changed to $myip: moving the SSH rule"
    sed "s#^admin_cidr = .*#admin_cidr = \"$myip/32\"#" "$VARS" > "$VARS.new" && mv "$VARS.new" "$VARS" # sed -i differs between macOS and Linux
    terraform -chdir=infra apply -input=false -auto-approve -target=aws_security_group.main >/dev/null && log "SSH rule moved"
  fi
  # The orchestrator stops itself when the sweep ends (shutdown behaviour "stop", so its disk
  # keeps the results while this computer is asleep or closed): start it again to copy them. Its
  # public address changes on start, so the Terraform outputs are refreshed.
  region=$(sed -n 's/^region = "\(.*\)"/\1/p' "$VARS")
  oid=$(aws ec2 describe-instances --region "$region" --filters Name=tag:Name,Values=authpq-orchestrator \
    Name=instance-state-name,Values=stopped,stopping --query 'Reservations[0].Instances[0].InstanceId' --output text 2>/dev/null)
  if [ -n "$oid" ] && [ "$oid" != None ]; then
    log "orchestrator $oid is stopped (sweep ended): starting it to copy the results"
    aws ec2 wait instance-stopped --region "$region" --instance-ids "$oid"
    aws ec2 start-instances --region "$region" --instance-ids "$oid" >/dev/null &&
      aws ec2 wait instance-status-ok --region "$region" --instance-ids "$oid" &&
      terraform -chdir=infra apply -refresh-only -input=false -auto-approve >/dev/null && log "orchestrator running again"
  fi
  O=$(ip orchestrator)
  last=$($ADMIN_SSH "$O" "grep '^=== .* FULL ' $REPO/results/ec2/sweep.log | tail -n 1" 2>/dev/null)
  if [ -n "$last" ]; then
    log "sweep ended: $last"
    if sh infra/down.sh; then
      log "results copied to results/ec2/ and the cluster destroyed"
      exit 0
    fi
    log "down failed; retrying at the next check"
  elif ! state=$(terraform -chdir=infra state list 2>&1); then
    # Not the same as an empty state: destroying here would take the orchestrator and its results.
    log "cannot read the Terraform state, nothing changed: $(echo "$state" | grep -m 1 Error)"
  elif ! echo "$state" | grep -q '^aws_instance\.host\['; then
    # A teardown that copied the results but stopped part-way (e.g. one failed API call)
    # leaves resources with no hosts: finish it.
    log "no hosts left in the state: finishing the teardown"
    terraform -chdir=infra destroy -input=false -auto-approve >/dev/null && rm -f "$VARS" && { log "teardown finished"; exit 0; }
  else
    running=$(aws ec2 describe-instances --region "$region" \
      --filters Name=tag:Project,Values=authpq-redac Name=instance-state-name,Values=pending,running \
      --query 'length(Reservations[].Instances[])' --output text 2>/dev/null)
    # Only while the sweep is still running on a reachable orchestrator: after the sweep the
    # workers are gone on purpose, and an unreachable orchestrator says nothing about them.
    if [ -n "$running" ] && { [ "$running" -lt "$expected" ] || [ $redo = 1 ]; } && $ADMIN_SSH "$O" "tmux has-session -t sweep" 2>/dev/null; then
      log "$running of $expected hosts running: recreating the missing ones"
      if sh infra/up.sh >/dev/null && sh infra/setup.sh >/dev/null; then
        redo=0
        log "hosts recreated and set up"
        # A runner copies its programs (/tmp/authpq-bin-*) to each host once; a replaced host
        # lacks them, and every later run of that runner would fail at start-up (exit 127).
        $ADMIN_SSH "$O" ". $REPO/infra/remote/hosts.sh; for b in /tmp/authpq-bin-*; do [ -d \"\$b\" ] || continue;
          for h in \$VALIDATORS \$MEMBER_HOSTS; do \$SSH \"\$h\" \"test -d \$b\" </dev/null ||
            { tar -cf - -C / \"\${b#/}\" | \$SSH \"\$h\" 'tar -xpf - -C /' && echo \"\$h\"; }; done; done" 2>&1 |
          sed 's/^/  programs copied to /' && log "programs copied"
      else
        redo=1
        log "recreation failed; retrying at the next check"
      fi
    else
      log "running ($running hosts): $($ADMIN_SSH "$O" "tail -n 1 $REPO/results/ec2/sweep.log" 2>/dev/null)"
    fi
  fi
  sleep "$PERIOD"
done
