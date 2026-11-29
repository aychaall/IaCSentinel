resource "aws_kms_key" "demo_key" {
  description             = "KMS key without rotation"
  deletion_window_in_days = 7
  enable_key_rotation     = false
}
