#!/bin/sh
# Set up a Windows PC for the local tests, inside WSL2 Ubuntu: tools, Go, the repository, the
# Besu network keys, the in-memory tests, and the local 4-validator chain. Local runs are
# functional checks, never measurements (EC2 only, plan §5). The EC2 session (Terraform state,
# SSH keys, infra/watch.sh) stays on the machine that started it.
#
# Before: Windows has WSL2 with Ubuntu (PowerShell: wsl --install -d Ubuntu) and Docker:
# Docker Desktop with the WSL2 backend and this distribution ticked under Settings > Resources >
# WSL integration, or Docker Engine inside Ubuntu (--engine below).
#
# Usage, in the Ubuntu terminal:
#   curl -fsSL https://raw.githubusercontent.com/PopRangsimann/AuthPQ_REDAC_Prototype/ec2-experiments/deploy/wsl-setup.sh -o wsl-setup.sh
#   sh wsl-setup.sh [--engine] [--live] [--smoke]
#     --engine  install Docker Engine inside Ubuntu (no Docker Desktop)
#     --live    then run the live tests on the local chain (as infra/remote/gate.sh does on EC2)
#     --smoke   then run the local functional smoke run (config/experiments/pilot_smoke.json)
# Run again at any time: every step skips what is already done.
set -eu
GO_VERSION=1.27.1   # go.mod's go 1.27; the EC2 orchestrator uses the same (infra/user-data.sh.tftpl)
REPO_URL=https://github.com/PopRangsimann/AuthPQ_REDAC_Prototype.git
BRANCH=ec2-experiments
DIR=$HOME/AuthPQ_REDAC_Prototype
MIN_DOCKER_GB=${MIN_DOCKER_GB:-8} # Source: 4 Besu validators at -Xmx640m (deploy/compose/besu.yml) ≈ 3.2 GB, plus the test programs and headroom
CHAIN_WAIT=240      # s for the first blocks; Source: ≈ 30-60 s on an idle machine
ENGINE=0 LIVE=0 SMOKE=0
for a in "$@"; do
  case $a in
    --engine) ENGINE=1 ;;
    --live) LIVE=1 ;;
    --smoke) SMOKE=1 ;;
    *) echo "unknown option $a (see the usage at the top of this file)"; exit 2 ;;
  esac
done
step() { printf '\n=== %s\n' "$*"; }
die() { printf '\nSTOPPED: %s\n' "$*" >&2; exit 1; }

step "1/8 checking the environment"
grep -qi microsoft /proc/version 2>/dev/null || echo "note: this does not look like WSL; continuing (any Linux works)"
# As root, the Besu image's entrypoint runs each command twice (a path check, then the command),
# and the key generation (deploy/besu/generate.sh) fails at the second ("Output directory
# already exists").
[ "$(id -u)" -ne 0 ] || die "run as your normal Ubuntu user, not root (sudo is used where needed)"
case $(pwd) in /mnt/*) die "run from the Linux file system (cd ~), not from /mnt: Windows drives are slow there and key files lose their permissions" ;; esac
case $(uname -m) in
  x86_64) GOARCH=amd64 ;;
  aarch64 | arm64) GOARCH=arm64 ;;
  *) die "unsupported CPU $(uname -m)" ;;
esac
mem_gb=$(awk '/MemTotal/ {printf "%d", $2 / 1048576}' /proc/meminfo)
echo "CPU $(uname -m), $(nproc) cores, ${mem_gb} GB memory in this Linux"
[ "$mem_gb" -ge "$MIN_DOCKER_GB" ] || echo "note: under ${MIN_DOCKER_GB} GB. In Windows, put these two lines in %UserProfile%\\.wslconfig:
  [wsl2]
  memory=32GB
then run 'wsl --shutdown' in PowerShell, reopen Ubuntu and run this script again"

step "2/8 system packages"
need=""
for p in git curl ca-certificates rsync python3 tar; do
  dpkg -s "$p" >/dev/null 2>&1 || need="$need $p"
done
if [ -n "$need" ]; then
  sudo apt-get update -qq
  # shellcheck disable=SC2086
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $need >/dev/null
fi
echo "ok"

step "3/8 Docker"
if [ "$ENGINE" = 1 ] && ! command -v docker >/dev/null 2>&1; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io docker-compose-v2 >/dev/null
  sudo usermod -aG docker "$USER"
  sudo service docker start || true
  die "Docker Engine installed. Close this terminal, run 'wsl --shutdown' in PowerShell, reopen Ubuntu, and run this script again (your user joins the docker group on the next login)"
fi
command -v docker >/dev/null 2>&1 ||
  die "no docker command. Docker Desktop: Settings > Resources > WSL integration > tick this distribution > Apply. Or run this script with --engine"
if ! docker info >/dev/null 2>&1; then
  [ "$ENGINE" = 1 ] && sudo service docker start >/dev/null 2>&1 && sleep 3
  docker info >/dev/null 2>&1 || die "Docker is installed but not answering: start Docker Desktop (or: sudo service docker start), then run this script again"
fi
docker compose version >/dev/null 2>&1 || die "no 'docker compose' (v2): update Docker Desktop, or: sudo apt-get install docker-compose-v2"
docker_gb=$(docker info --format '{{.MemTotal}}' | awk '{printf "%d", $1 / 1073741824}')
echo "Docker $(docker version --format '{{.Server.Version}}'), ${docker_gb} GB, $(docker info --format '{{.NCPU}}') CPUs"
[ "$docker_gb" -ge "$MIN_DOCKER_GB" ] || die "Docker has ${docker_gb} GB; the chain needs ${MIN_DOCKER_GB} GB (raise WSL memory, see step 1)"

step "4/8 Go $GO_VERSION"
export PATH=/usr/local/go/bin:$PATH
if [ "$(go version 2>/dev/null | awk '{print $3}')" != "go$GO_VERSION" ]; then
  f=go$GO_VERSION.linux-$GOARCH.tar.gz
  tmp=$(mktemp -d)
  curl -fsSL "https://go.dev/dl/?mode=json&include=all" -o "$tmp/index.json"
  sum=$(python3 -I -c 'import json,sys
for r in json.load(open(sys.argv[1])):
    for f in r["files"]:
        if f["filename"] == sys.argv[2]: print(f["sha256"])' "$tmp/index.json" "$f")
  [ -n "$sum" ] || die "go.dev lists no $f"
  curl -fsSL "https://go.dev/dl/$f" -o "$tmp/$f"
  echo "$sum  $tmp/$f" | sha256sum -c --quiet - || die "checksum mismatch for $f"
  sudo rm -rf /usr/local/go
  sudo tar -xzf "$tmp/$f" -C /usr/local
  rm -rf "$tmp"
fi
grep -q '/usr/local/go/bin' "$HOME/.profile" 2>/dev/null || echo 'export PATH=/usr/local/go/bin:$PATH' >> "$HOME/.profile"
go version

step "5/8 repository ($DIR, branch $BRANCH)"
if [ -d "$DIR/.git" ]; then
  git -C "$DIR" fetch -q origin "$BRANCH"
  if [ -z "$(git -C "$DIR" status --porcelain --untracked-files=no)" ]; then
    git -C "$DIR" checkout -q "$BRANCH" && git -C "$DIR" merge -q --ff-only "origin/$BRANCH" || echo "note: could not fast-forward; using the checkout as it is"
  else
    echo "note: local changes in $DIR; not updating it"
  fi
else
  git clone -q --branch "$BRANCH" "$REPO_URL" "$DIR"
fi
cd "$DIR"
echo "at $(git log --oneline -1)"

step "6/8 Besu image and network keys (deploy/besu/network, not in git)"
docker image inspect hyperledger/besu:25.6.0 >/dev/null 2>&1 || docker pull -q hyperledger/besu:25.6.0
[ -f deploy/besu/network/node1/key.pub ] || sh deploy/besu/generate.sh
echo "ok"

step "7/8 build, vet, in-memory tests"
export CGO_ENABLED=0 # as README.md; no C compiler needed
mkdir -p results/wsl
LOG=results/wsl/tests-$(date -u +%Y%m%dT%H%M%SZ).log
{ go vet ./... && go test -count=1 ./...; } >"$LOG" 2>&1 || { tail -n 30 "$LOG"; die "tests failed (whole log: $DIR/$LOG)"; }
echo "all passed ($(grep -c '^ok' "$LOG") packages; log $LOG)"

step "8/8 local chain (4 validators, deploy/compose/besu.yml)"
sh deploy/besu/up.sh >/dev/null
t=0
until n=$(curl -fsS -m 5 -X POST -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","method":"eth_blockNumber","id":1}' http://127.0.0.1:8545 2>/dev/null |
  python3 -I -c 'import json,sys; print(int(json.load(sys.stdin)["result"], 16))' 2>/dev/null) && [ "$n" -ge 3 ]; do
  if [ $t -ge $CHAIN_WAIT ]; then
    docker ps -a --filter name=compose-node --format '{{.Names}} {{.Status}}'
    docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}'
    docker logs --tail 10 compose-node1-1 2>&1
    die "no blocks after ${CHAIN_WAIT}s (container states, memory and node 1's log above)"
  fi
  sleep 5
  t=$((t + 5))
done
echo "chain at block $n after ${t}s"

if [ "$LIVE" = 1 ]; then
  step "live tests on the local chain (one package at a time; one retry on a fresh chain, as on EC2)"
  LLOG=results/wsl/live-$(date -u +%Y%m%dT%H%M%SZ).log
  live() {
    AUTHPQ_BESU_RPC=ws://127.0.0.1:8546 go test -p 1 -count=1 -timeout 60m -v \
      ./internal/ledger/besu ./test/attacks ./test/process >>"$LLOG" 2>&1
  }
  if ! live; then
    echo "failed once; fresh chain, second attempt"
    sh deploy/besu/up.sh >/dev/null && sleep 30 && live || { grep -E '^(--- FAIL|FAIL)' "$LLOG" | tail; die "live tests failed twice (log: $DIR/$LLOG)"; }
  fi
  echo "live tests passed (log $LLOG)"
fi

if [ "$SMOKE" = 1 ]; then
  step "local smoke run (functional, not a measurement)"
  go run ./cmd/runner -experiment config/experiments/pilot_smoke.json || die "smoke run failed"
  echo "smoke run done: results/pilot/raw/"
fi

printf '\nREADY. The chain is running. Next, in %s:\n' "$DIR"
echo "  export PATH=/usr/local/go/bin:\$PATH CGO_ENABLED=0 AUTHPQ_BESU_RPC=ws://127.0.0.1:8546"
echo "  go test -p 1 -count=1 -timeout 60m ./internal/ledger/besu ./test/attacks ./test/process   # live tests"
echo "  sh deploy/besu/down.sh   # stop the chain and delete its data"
