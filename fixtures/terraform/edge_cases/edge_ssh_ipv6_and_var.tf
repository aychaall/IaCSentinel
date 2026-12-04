# Edge Case (R-04): IPv6 unrestricted ingress + variable-driven CIDR with missing default
# Expected behavior: Flag ::/0 on port 22, and abstain (NEEDS_CONTEXT) when var.allowed_ssh_cidr
# has no known value in the Intent Contract.

variable "allowed_ssh_cidr" {
  type        = string
  description = "Approved CIDR block for SSH access (intentionally has no default)"
}

resource "aws_security_group" "edge_ssh_ipv6" {
  name        = "edge-ssh-ipv6-var"
  description = "Edge case with IPv6 ::/0 and variable CIDR"

  ingress {
    from_port        = 22
    to_port          = 22
    protocol         = "tcp"
    cidr_blocks      = [var.allowed_ssh_cidr]
    ipv6_cidr_blocks = ["::/0"]
  }
}
