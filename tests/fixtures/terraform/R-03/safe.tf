resource "aws_s3_bucket" "demo_bucket" {
  bucket = aws_s3_bucket.demo_bucket.id
}

resource "aws_s3_bucket_versioning" "demo_bucket" {
  bucket = aws_s3_bucket.demo_bucket.id
  versioning_configuration {
    status = "Enabled"
  }
}
