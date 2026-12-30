# Sourced on the orchestrator host by the other scripts in infra/remote. The addresses are
# fixed in infra/main.tf and config/topology/ec2.json.
VALIDATORS="10.42.1.11 10.42.1.12 10.42.1.13 10.42.1.14"
MEMBER_HOSTS="10.42.1.21 10.42.1.22"
# Cluster key: created on the orchestrator by infra/setup.sh, authorized on the other hosts.
# Host keys are not pinned inside the private subnet: a reclaimed spot host comes back at the
# same address with a new host key (infra/watch.sh), and a pinned key would refuse it.
HOSTKEYS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
SSH="ssh -l ec2-user -i $HOME/.ssh/cluster -o BatchMode=yes $HOSTKEYS -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -o ConnectTimeout=10"
BESU_IMAGE=hyperledger/besu:25.6.0
# Besu on vCPUs 0-2 of a validator host; the sidecar is pinned to vCPU 3 (config/topology/ec2.json).
BESU_CPUS=0-2
