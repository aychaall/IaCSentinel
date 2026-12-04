# Edge Case (R-09): IAM wildcard Resource with Condition for non-resource-level action
# ec2:DescribeInstances does not support resource-level permissions in AWS IAM;
# Resource = "*" is required and not automatically a misconfiguration.

resource "aws_iam_policy" "edge_describe_only" {
  name        = "edge-ec2-describe-conditional"
  description = "Read-only EC2 DescribeInstances with region condition"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ec2:DescribeInstances"]
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:RequestedRegion" = "us-east-1"
          }
        }
      }
    ]
  })
}
