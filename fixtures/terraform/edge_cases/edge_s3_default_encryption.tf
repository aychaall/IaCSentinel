# Edge Case (R-02): Policy-dependent S3 encryption
# AWS S3 applies SSE-S3 by default to new object uploads.
# Absence of an explicit encryption block does not prove objects are unencrypted;
# flag only when the Intent Contract requires SSE-KMS or a specific key policy.

resource "aws_s3_bucket" "edge_default_encryption" {
  bucket = "iacsentinel-edge-default-encryption"
}
