#!/bin/sh
# Install what the operator's EC2 scripts (infra/*.sh) need on Ubuntu, WSL2 included: rsync,
# ssh, python3, the AWS CLI and Terraform. No Go or Docker: tests and programs run on EC2.
# Usage: sh infra/pc-setup.sh   Then sign in to AWS yourself (aws configure), in this Ubuntu.
# Run again at any time: it skips what is installed.
set -eu
TF_VERSION=1.17.3 # current release on 2026-12-31; infra/main.tf needs >= 1.6
SUDO=
[ "$(id -u)" -eq 0 ] || SUDO=sudo
case $(uname -m) in
  x86_64) AWS_ARCH=x86_64 TF_ARCH=amd64 ;;
  aarch64 | arm64) AWS_ARCH=aarch64 TF_ARCH=arm64 ;;
  *) echo "pc-setup: unsupported CPU $(uname -m)" >&2; exit 1 ;;
esac
$SUDO apt-get update -qq
$SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git curl ca-certificates rsync openssh-client python3 unzip >/dev/null
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if ! command -v aws >/dev/null 2>&1; then
  curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-$AWS_ARCH.zip" -o "$tmp/aws.zip"
  unzip -q "$tmp/aws.zip" -d "$tmp"
  $SUDO "$tmp/aws/install" >/dev/null
fi
if ! command -v terraform >/dev/null 2>&1; then
  f=terraform_${TF_VERSION}_linux_$TF_ARCH.zip
  u=https://releases.hashicorp.com/terraform/$TF_VERSION
  curl -fsSL "$u/$f" -o "$tmp/$f"
  curl -fsSL "$u/terraform_${TF_VERSION}_SHA256SUMS" -o "$tmp/sums"
  (cd "$tmp" && grep " $f\$" sums | sha256sum -c --quiet -)
  unzip -q "$tmp/$f" terraform -d "$tmp"
  $SUDO install -m 0755 "$tmp/terraform" /usr/local/bin/terraform
fi
aws --version
terraform version | head -n 1
rsync --version | head -n 1
echo "ready; sign in with: aws configure"
