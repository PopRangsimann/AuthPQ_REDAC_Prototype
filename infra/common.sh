# Sourced by the operator's scripts in infra/ (run from the repository root on the Mac).
set -eu
KEY=infra/.ssh/authpq_ec2
ADMIN_SSH="ssh -i $KEY -l ec2-user -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=infra/.ssh/known_hosts -o ConnectTimeout=10 -o ServerAliveInterval=15 -o LogLevel=ERROR"
REPO=authpq   # the checkout on the orchestrator: /home/ec2-user/authpq
# ip NAME: public IP of a host from the Terraform state.
ip() { terraform -chdir=infra output -json public_ips | python3 -I -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
# all_hosts: every host the Terraform state holds (members2 only while E2b needs it).
all_hosts=$(terraform -chdir=infra output -json public_ips 2>/dev/null | python3 -I -c 'import json,sys; print(" ".join(json.load(sys.stdin)))' 2>/dev/null || true)
