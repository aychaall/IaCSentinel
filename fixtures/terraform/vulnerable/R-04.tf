resource "aws_security_group" "demo_sg" {
  name        = "demo-sg-ssh-vulnerable"
  description = "Security group with unrestricted SSH"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
