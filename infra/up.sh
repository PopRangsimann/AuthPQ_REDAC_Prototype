#!/bin/sh
# Create or update the EC2 cluster (infra/main.tf). Usage (repository root):
#   sh infra/up.sh                 # create: region ap-southeast-1, two committee hosts (n up to 32)
#   MEMBER_HOSTS=1 sh infra/up.sh  # one committee host (members 1-16): enough for every experiment but E2b at n = 32
# The chosen region, zone and SSH source are kept in infra/cluster.auto.tfvars, so later
# applies (and infra/down.sh) use the same ones. Then: sh infra/setup.sh
. infra/common.sh
aws sts get-caller-identity >/dev/null
VARS=infra/cluster.auto.tfvars
if [ ! -f "$VARS" ]; then
  REGION=${REGION:-ap-southeast-1}
  # No cluster is recorded here, but one started from another computer may exist: its state is
  # there, and a second cluster would double the cost.
  OLD=$(aws ec2 describe-instances --region "$REGION" --filters Name=tag:Project,Values=authpq-redac \
    Name=instance-state-name,Values=pending,running,stopping,stopped --query 'Reservations[].Instances[].InstanceId' --output text)
  [ -z "$OLD" ] || { echo "up: $REGION already has authpq-redac instances ($OLD); tear them down where they were started" >&2; exit 1; }
  TYPES="c7g.2xlarge c7g.xlarge c7g.4xlarge"
  # A zone that offers all three instance types.
  AZ=$(for t in $TYPES; do
    aws ec2 describe-instance-type-offerings --region "$REGION" --location-type availability-zone \
      --filters Name=instance-type,Values="$t" --query 'InstanceTypeOfferings[].Location' --output text | tr '\t' '\n' | sort -u
  done | sort | uniq -c | awk '$1 == 3 {print $2}' | head -1)
  [ -n "$AZ" ] || { echo "up: no zone in $REGION offers $TYPES" >&2; exit 1; }
  MYIP=$(curl -fsS https://checkip.amazonaws.com)
  NEW=1
  printf 'region = "%s"\naz = "%s"\nadmin_cidr = "%s/32"\n' "$REGION" "$AZ" "$MYIP" > "$VARS"
fi
REGION=$(sed -n 's/^region = "\(.*\)"/\1/p' "$VARS")
N=${MEMBER_HOSTS:-2}
# A worker missing from an existing cluster was a spot instance that AWS took back. Its
# replacement runs on-demand: when AWS is short of spot capacity it takes back replacements
# within minutes, and the sweep never gets a complete cluster (finding 58).
if [ -z "${NEW:-}" ]; then
  HAVE=$(aws ec2 describe-instances --region "$REGION" --filters Name=tag:Project,Values=authpq-redac \
    Name=instance-state-name,Values=pending,running --query 'Reservations[].Instances[].Tags[?Key==`Name`].Value[]' --output text)
  OD=$(sed -n 's/^ondemand = \[\(.*\)\]/\1/p' "$VARS" | tr '",' '  ')
  case " $(echo $HAVE) " in *" authpq-orchestrator "*)
    for h in validator1 validator2 validator3 validator4 $(seq -f 'members%g' 1 "$N"); do
      case " $(echo $HAVE) " in *" authpq-$h "*) continue ;; esac
      case " $(echo $OD) " in *" $h "*) ;; *) OD="$OD $h" ;; esac
    done ;;
  esac
  if [ -n "$(echo $OD)" ]; then
    { grep -v '^ondemand = ' "$VARS"; echo "ondemand = [$(printf '"%s",' $OD)]"; } > "$VARS.new" && mv "$VARS.new" "$VARS"
    echo "on-demand from now on: $(echo $OD)"
  fi
fi
NEED=$((8 + 4 * 4 + N * 16))
for code in L-1216C47A L-34B43A08; do   # on-demand standard vCPUs; spot standard vCPUs
  LIMIT=$(aws service-quotas get-service-quota --region "$REGION" --service-code ec2 --quota-code $code \
    --query 'Quota.Value' --output text 2>/dev/null || echo unknown)
  echo "quota $code: $LIMIT vCPUs (cluster needs at most $NEED)"
  case $LIMIT in unknown) ;; *) [ "${LIMIT%.*}" -ge "$NEED" ] || { echo "up: vCPU quota too low" >&2; exit 1; } ;; esac
done
mkdir -p infra/.ssh && chmod 700 infra/.ssh
[ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N '' -C authpq-ec2 -f "$KEY"
cat "$VARS"
terraform -chdir=infra init -input=false >/dev/null
terraform -chdir=infra apply -input=false -auto-approve -var "member_hosts=$N" -var "public_key_path=.ssh/authpq_ec2.pub"
terraform -chdir=infra output public_ips
