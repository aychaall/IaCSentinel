# IaCSentinel Shared Fixtures

This directory contains standardized shared fixtures for IaCSentinel, kept separate from `tests/`.

## Structure

- `terraform/vulnerable/` & `terraform/secure/`: Sample vulnerable (`R-01.tf`..`R-10.tf`) and secure (`R-01.tf`..`R-10.tf`) Terraform configurations for all 10 curated AWS security control categories.
- `terraform/edge_cases/`: Reserved for edge-case Terraform fixtures (variables, locals, dynamic blocks).
- `findings/normalized/`: Normalized `Finding` JSON files (`R-01.json`..`R-10.json`), validated against the `Finding` Pydantic model.
- `findings/checkov/` & `findings/trivy/`: Reserved for raw scanner outputs (Member A).
- `expected/assessments/`: Representative `SecurityAssessment` (`security_assessment.json`) and `Abstention` (`abstention.json`) outputs.
- `expected/reviews/`: Representative `ReviewDecision` (`review_decision.json`) output.
- `expected/verification/`: Reserved for verification report fixtures (Member B).
- `patches/valid/`: Representative `PatchProposal` (`patch_proposal.json`).
- `patches/invalid/` & `patches/adversarial/`: Reserved for gate rejection and adversarial patch fixtures (Members B & C).
- `secrets/`: Reserved for synthetic secret-canary fixtures (Member A).

## Rule Catalog Mapping & Ownership

| Rule Key | Category | Scanner Rule ID | Member Owner |
|---|---|---|---|
| R-01 | S3 public access controls | CKV_AWS_54 | Member A |
| R-02 | S3 encryption policy | CKV_AWS_145 | Member A |
| R-03 | S3 versioning | CKV_AWS_21 | Member A |
| R-04 | SSH/RDP exposure | CKV_AWS_24 | Member B |
| R-05 | RDS public accessibility | CKV_AWS_17 | Member B |
| R-06 | RDS storage encryption | CKV_AWS_16 | Member C |
| R-07 | EBS volume encryption | CKV_AWS_3 | Member C |
| R-08 | EC2 IMDSv2 | CKV_AWS_79 | Member B |
| R-09 | IAM wildcard permissions | CKV_AWS_62 | Member C |
| R-10 | KMS rotation | CKV_AWS_7 | Member A |

All fixtures use synthetic data and zero credentials or secrets.
