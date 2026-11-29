# IaCSentinel Shared Test Fixtures

This directory contains standardized shared test fixtures for IaCSentinel.

## Structure

- `terraform/R-01` through `terraform/R-10`: Sample vulnerable and safe Terraform configurations for each of the 10 curated AWS security control categories.
- `findings/R-01.json` through `findings/R-10.json`: Normalized Finding JSON files corresponding to each rule, validated against the `Finding` Pydantic model.
- `agent_outputs/`: Representative serialized outputs for each agent stage:
  - `security_assessment.json` (`SecurityAssessment` model)
  - `patch_proposal.json` (`PatchProposal` model)
  - `review_decision.json` (`ReviewDecision` model)
  - `abstention.json` (`Abstention` model)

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
