"""Unit tests for scanner wrappers and finding normalization/deduplication."""

import pytest

from iacsentinel.contracts import ScannerError
from iacsentinel.normalization import deduplicate_findings, normalize_checkov, normalize_trivy
from iacsentinel.scanners import scan


def test_normalize_checkov_and_trivy_and_deduplicate():
    ckv_json = {
        "results": {
            "failed_checks": [
                {
                    "check_id": "CKV_AWS_54",
                    "check_name": "Ensure S3 bucket has block public policy enabled",
                    "file_path": "/R-01.tf",
                    "file_line_range": [1, 4],
                    "resource": "aws_s3_bucket.demo_bucket",
                    "severity": "HIGH",
                }
            ]
        }
    }
    trivy_json = {
        "Results": [
            {
                "Target": "R-01.tf",
                "Misconfigurations": [
                    {
                        "ID": "AVD-AWS-0086",
                        "Title": "S3 Access block should block public policy",
                        "Severity": "HIGH",
                        "Status": "FAIL",
                        "Message": "No public access block",
                        "CauseMetadata": {
                            "Resource": "aws_s3_bucket.demo_bucket",
                            "StartLine": 1,
                            "EndLine": 4,
                        },
                    }
                ],
            }
        ]
    }

    f_ckv = normalize_checkov(ckv_json, base_path=".")
    f_trivy = normalize_trivy(trivy_json, base_path=".")
    assert len(f_ckv) == 1
    assert len(f_trivy) == 1

    deduped = deduplicate_findings(f_ckv + f_trivy)
    assert len(deduped) == 1
    assert "Corroborated by trivy" in deduped[0].evidence


def test_scan_missing_path_raises():
    with pytest.raises(ScannerError):
        scan("nonexistent/path/to/tf")
