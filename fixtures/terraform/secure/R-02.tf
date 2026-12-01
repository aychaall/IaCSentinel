resource "aws_s3_bucket" "demo_bucket" {
  bucket = "iacsentinel-demo-bucket-r02"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "demo_bucket" {
  bucket = aws_s3_bucket.demo_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}
