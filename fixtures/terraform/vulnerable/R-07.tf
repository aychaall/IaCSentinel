resource "aws_ebs_volume" "demo_volume" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = false
}
