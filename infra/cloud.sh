#!/bin/sh
# Run the whole EC2 session from AWS CloudShell, with nothing on a computer of ours: a small
# controller host (t4g.small) runs infra/controller.sh, which starts the cluster, watches it,
# saves everything to a private S3 bucket, destroys the cluster and terminates itself.
# Usage, in CloudShell (repository root):
#   sh infra/cloud.sh start     sh infra/cloud.sh status
# CloudShell can be closed after "start". The IAM role and the bucket stay afterwards.
set -eu
export AWS_PAGER=""
export AWS_REGION=${REGION:-ap-southeast-1} AWS_DEFAULT_REGION=${REGION:-ap-southeast-1}
BRANCH=${BRANCH:-anti-censorship-check}
REPO_URL=https://github.com/PopRangsimann/AuthPQ_REDAC_Prototype.git
TF_VERSION=1.17.3
NAME=authpq-controller
die() { echo "cloud: $*" >&2; exit 1; }
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
BUCKET=authpq-redac-results-$ACCOUNT

live() { # instances of a Project tag that still exist
  aws ec2 describe-instances --filters "Name=tag:Project,Values=$1" \
    Name=instance-state-name,Values=pending,running,stopping,stopped \
    --query 'Reservations[].Instances[].InstanceId' --output text
}

case ${1:-} in
status)
  echo "controller: $(live $NAME)"
  echo "cluster:    $(live authpq-redac)"
  run=$(aws s3 ls "s3://$BUCKET/" | awk '$1 == "PRE" {print $2}' | sort | tail -n 1)
  [ -n "$run" ] || die "nothing saved yet"
  for f in controller.log watch.log status.txt; do
    echo "=== $run$f"
    aws s3 cp "s3://$BUCKET/${run}results/$f" - 2>/dev/null | tail -n 25 || true
  done
  exit 0 ;;
start) ;;
*) die "usage: sh infra/cloud.sh start|status" ;;
esac

old=$(live $NAME)
[ -z "$old" ] || die "a controller already exists: $old"
[ -z "$(live authpq-redac)" ] || echo "an earlier session still runs; the controller waits until it is torn down"
COMMIT=$(git ls-remote "$REPO_URL" "refs/heads/$BRANCH" | cut -f1)
[ -n "$COMMIT" ] || die "no branch $BRANCH on GitHub"

if ! aws s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; then
  if [ "$AWS_REGION" = us-east-1 ]; then
    aws s3api create-bucket --bucket "$BUCKET" >/dev/null
  else
    aws s3api create-bucket --bucket "$BUCKET" --create-bucket-configuration "LocationConstraint=$AWS_REGION" >/dev/null
  fi
fi
aws s3api put-public-access-block --bucket "$BUCKET" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

if ! aws iam get-role --role-name $NAME >/dev/null 2>&1; then
  aws iam create-role --role-name $NAME --assume-role-policy-document \
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}' >/dev/null
fi
# EC2 for Terraform; SSM core for the image lookup and a Session Manager shell (no open port).
for p in AmazonEC2FullAccess AmazonSSMManagedInstanceCore; do
  aws iam attach-role-policy --role-name $NAME --policy-arn "arn:aws:iam::aws:policy/$p"
done
aws iam put-role-policy --role-name $NAME --policy-name results --policy-document \
  '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject","s3:ListBucket"],"Resource":["arn:aws:s3:::'"$BUCKET"'","arn:aws:s3:::'"$BUCKET"'/*"]},{"Effect":"Allow","Action":"servicequotas:GetServiceQuota","Resource":"*"}]}'
if ! aws iam get-instance-profile --instance-profile-name $NAME >/dev/null 2>&1; then
  aws iam create-instance-profile --instance-profile-name $NAME >/dev/null
fi
if [ "$(aws iam get-instance-profile --instance-profile-name $NAME --query 'length(InstanceProfile.Roles)' --output text)" = 0 ]; then
  aws iam add-role-to-instance-profile --instance-profile-name $NAME --role-name $NAME
fi

RUN=$(date -u +%Y%m%dT%H%M%SZ)
UD=$(mktemp)
trap 'rm -f "$UD"' EXIT
cat > "$UD" <<EOF
#!/bin/sh
set -eu
trap '[ \$? -eq 0 ] || shutdown -h now' EXIT # a failed setup terminates this host
dnf install -y git rsync tmux python3 unzip openssh-clients procps-ng
cd "\$(mktemp -d)"
f=terraform_${TF_VERSION}_linux_arm64.zip
u=https://releases.hashicorp.com/terraform/$TF_VERSION
curl -fsSLO "\$u/\$f"
curl -fsSL "\$u/terraform_${TF_VERSION}_SHA256SUMS" | grep " \$f\\$" | sha256sum -c -
unzip -q "\$f" terraform
install -m 0755 terraform /usr/local/bin/terraform
cd / # ec2-user cannot read the temporary directory
H=/home/ec2-user
runuser -u ec2-user -- git clone -q --branch $BRANCH $REPO_URL \$H/authpq
runuser -u ec2-user -- git -C \$H/authpq reset -q --hard $COMMIT
systemd-run --unit=authpq --uid=ec2-user --working-directory=\$H/authpq \\
  --setenv=HOME=\$H --setenv=PATH=/usr/local/bin:/usr/bin:/bin --setenv=REGION=$AWS_REGION \\
  --setenv=AWS_REGION=$AWS_REGION --setenv=AWS_DEFAULT_REGION=$AWS_REGION --setenv=AWS_PAGER= \\
  sh infra/controller.sh $BUCKET/$RUN
EOF

n=0 # a new instance profile takes some seconds to be usable
until ID=$(aws ec2 run-instances --instance-type t4g.small \
  --image-id resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 \
  --iam-instance-profile Name=$NAME --instance-initiated-shutdown-behavior terminate \
  --metadata-options HttpTokens=required --user-data "file://$UD" \
  --block-device-mappings 'DeviceName=/dev/xvda,Ebs={VolumeSize=20,VolumeType=gp3}' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$NAME},{Key=Project,Value=$NAME}]" \
  --query 'Instances[0].InstanceId' --output text); do
  n=$((n + 1))
  [ $n -lt 6 ] || die "the controller did not start (message above)"
  sleep 10
done
echo "started controller $ID, commit $COMMIT"
echo "logs and results: s3://$BUCKET/$RUN/   follow with: sh infra/cloud.sh status"
