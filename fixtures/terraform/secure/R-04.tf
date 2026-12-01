resource "aws_security_group" "demo_sg" {
  name        = "demo-sg-ssh-safe"
  description = "Security group with restricted SSH"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
