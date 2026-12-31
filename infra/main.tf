# M9: the EC2 layout of decision D3 (b) on arm64 Graviton (decision D8 (a)): one orchestrator
# (runner, load generator, VPS), four validator hosts (one Besu validator and its sidecar
# each, decision D6) and two committee hosts (one pinned vCPU per member, up to n = 32), in
# one cluster placement group in one availability zone (decision D4 (a)).
#
# Private addresses are fixed, so config/topology/ec2.json is a static file. Create and tear
# down with infra/up.sh and infra/down.sh only; every instance also terminates itself after
# max_hours, so a forgotten cluster stops costing money.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "region" {
  type    = string
  default = "ap-southeast-1" # Singapore: closest region to the operator
}

variable "member_hosts" {
  description = "committee hosts: 1 holds members 1-16 (every experiment but E2b at n = 32), 2 holds up to 32"
  type        = number
  default     = 2 # the full sweep runs E2b (n = 32) in the same session as E1-E3
}

variable "spot" {
  description = "validator and committee hosts as one-time spot instances (cost); the orchestrator stays on-demand, since it holds the sweep's state"
  type        = bool
  default     = true
}

variable "ondemand" {
  description = "worker hosts that run on-demand even if spot is true: infra/up.sh adds each host whose spot instance AWS took back"
  type        = list(string)
  default     = []
}

variable "az" {
  description = "availability zone offering every instance type (infra/up.sh picks one)"
  type        = string
}

variable "admin_cidr" {
  description = "the only address range allowed to SSH in (the operator's public IP /32)"
  type        = string
}

variable "public_key_path" {
  type    = string
  default = ".ssh/authpq_ec2.pub"
}

variable "max_hours" {
  description = "each validator and committee host shuts down (and so terminates) after this many hours; infra/remote/full.sh powers them off as soon as the sweep ends"
  type        = number
  default     = 24
}

variable "orchestrator_max_hours" {
  description = "the orchestrator holds the results until infra/down.sh copies them: it shuts down (and stops, keeping its disk) later than the workers"
  type        = number
  default     = 36
}

variable "orchestrator_type" {
  type    = string
  default = "c7g.2xlarge" # 8 vCPU: VPS pinned to 2, runner and load generator on the rest
}

variable "validator_type" {
  type    = string
  default = "c7g.xlarge" # 4 vCPU: Besu on 3, its sidecar on 1
}

variable "member_type" {
  type    = string
  default = "c7g.4xlarge" # 16 vCPU: 16 members pinned one per vCPU; two hosts hold n = 32
}

locals {
  subnet_cidr     = "10.42.1.0/24"
  orchestrator_ip = "10.42.1.10"
  validator_ips   = ["10.42.1.11", "10.42.1.12", "10.42.1.13", "10.42.1.14"]
  member_ips      = ["10.42.1.21", "10.42.1.22"]
  tags            = { Project = "authpq-redac", Milestone = "M9" }
}

provider "aws" {
  region = var.region
  default_tags { tags = local.tags }
}

data "aws_ssm_parameter" "al2023_arm64" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

resource "aws_vpc" "main" {
  cidr_block           = "10.42.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = "authpq-redac" }
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
}

resource "aws_subnet" "main" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = local.subnet_cidr
  availability_zone       = var.az
  map_public_ip_on_launch = true
}

resource "aws_route_table" "main" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }
}

resource "aws_route_table_association" "main" {
  subnet_id      = aws_subnet.main.id
  route_table_id = aws_route_table.main.id
}

resource "aws_security_group" "main" {
  name   = "authpq-redac"
  vpc_id = aws_vpc.main.id
  ingress {
    description = "SSH from the operator only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }
  ingress {
    description = "all traffic between the cluster instances"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    self        = true
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_placement_group" "main" {
  name     = "authpq-redac"
  strategy = "cluster"
}

resource "aws_key_pair" "main" {
  key_name   = "authpq-redac"
  public_key = file(var.public_key_path)
}

locals {
  hosts = merge(
    { orchestrator = { ip = local.orchestrator_ip, type = var.orchestrator_type, role = "orchestrator" } },
    { for i, ip in local.validator_ips : "validator${i + 1}" => { ip = ip, type = var.validator_type, role = "validator" } },
    { for i, ip in slice(local.member_ips, 0, var.member_hosts) : "members${i + 1}" => { ip = ip, type = var.member_type, role = "members" } },
  )
}

locals {
  spot_hosts = toset([for k, h in local.hosts : k if var.spot && h.role != "orchestrator" && !contains(var.ondemand, k)])
}

resource "aws_instance" "host" {
  for_each               = local.hosts
  ami                    = data.aws_ssm_parameter.al2023_arm64.value
  instance_type          = each.value.type
  subnet_id              = aws_subnet.main.id
  private_ip             = each.value.ip
  vpc_security_group_ids = [aws_security_group.main.id]
  key_name               = aws_key_pair.main.key_name
  placement_group        = aws_placement_group.main.id
  # A one-time spot instance always terminates on shutdown, and AWS refuses the attribute.
  # The orchestrator stops instead: its disk keeps the results until infra/watch.sh (or
  # infra/down.sh) copies them, even if the session ends while the operator's Mac is closed.
  instance_initiated_shutdown_behavior = each.value.role == "orchestrator" ? "stop" : (contains(local.spot_hosts, each.key) ? null : "terminate")
  # A spot host that AWS reclaims is terminated; the run it was in fails and is repeated
  # (infra/remote/sweep.sh), and infra/up.sh + infra/setup.sh bring the host back.
  dynamic "instance_market_options" {
    for_each = contains(local.spot_hosts, each.key) ? [1] : []
    content {
      market_type = "spot"
      spot_options {
        spot_instance_type             = "one-time"
        instance_interruption_behavior = "terminate"
      }
    }
  }
  user_data = templatefile("${path.module}/user-data.sh.tftpl", {
    role        = each.value.role,
    max_minutes = (each.value.role == "orchestrator" ? var.orchestrator_max_hours : var.max_hours) * 60
  })
  root_block_device {
    volume_type = "gp3"
    volume_size = 40
  }
  metadata_options {
    http_tokens = "required"
  }
  tags = { Name = "authpq-${each.key}", Role = each.value.role }
  lifecycle {
    # A change of the first-boot script applies to new hosts only; a running cluster is never
    # replaced by it (an apply mid-sweep, e.g. to follow the operator's IP, must not restart hosts).
    ignore_changes = [user_data, ami]
  }
}

output "public_ips" {
  value = { for k, h in aws_instance.host : k => h.public_ip }
}

output "instance_types" {
  value = { for k, h in aws_instance.host : k => h.instance_type }
}
