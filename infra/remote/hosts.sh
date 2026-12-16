# Sourced on the orchestrator host by the other scripts in infra/remote. The addresses are
# fixed in infra/main.tf and config/topology/ec2.json.
VALIDATORS="10.42.1.11 10.42.1.12 10.42.1.13 10.42.1.14"
MEMBER_HOSTS="10.42.1.21 10.42.1.22"
# Cluster key: created on the orchestrator by infra/setup.sh, authorized on the other hosts.
SSH="ssh -l ec2-user -i $HOME/.ssh/cluster -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -o ConnectTimeout=10"
BESU_IMAGE=hyperledger/besu:25.6.0
# Besu on vCPUs 0-2 of a validator host; the sidecar is pinned to vCPU 3 (config/topology/ec2.json).
BESU_CPUS=0-2
