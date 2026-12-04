# Edge Case (R-10): Asymmetric KMS key
# Automatic key rotation is NOT supported by AWS for asymmetric, HMAC,
# imported-key-material, or custom-key-store keys.
# Expected behavior: NOT_APPLICABLE (do not recommend enable_key_rotation = true).

resource "aws_kms_key" "edge_asymmetric_key" {
  description              = "Asymmetric RSA KMS key where rotation is unsupported"
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 7
}
