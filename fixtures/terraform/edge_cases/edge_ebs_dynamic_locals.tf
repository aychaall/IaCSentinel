# Edge Case (R-07): Locals, dynamic/conditional expression, and unknown account-level context
# Expected behavior: Do not invent variable values or assume regional EBS encryption-by-default.

variable "ebs_encrypted" {
  type        = bool
  description = "Whether EBS volume encryption is explicitly enabled (no default)"
}

locals {
  volume_size_gb = 40
  volume_az      = "us-east-1a"
}

resource "aws_ebs_volume" "edge_dynamic_ebs" {
  availability_zone = local.volume_az
  size              = local.volume_size_gb
  encrypted         = var.ebs_encrypted
}
