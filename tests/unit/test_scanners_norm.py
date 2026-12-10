import pytest

from iacguard.contracts import ScannerError
from iacguard.normalization import deduplicate_findings, normalize_checkov
from iacguard.scanners import scan


def test_normalize_checkov_and_deduplicate():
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
                },
                {
                    "check_id": "CKV_AWS_53",
                    "check_name": "Ensure S3 bucket has block public ACLs enabled",
                    "file_path": "/R-01.tf",
                    "file_line_range": [1, 4],
                    "resource": "aws_s3_bucket.demo_bucket",
                    "severity": "HIGH",
                },
            ]
        }
    }

    f_ckv = normalize_checkov(ckv_json, base_path=".")
    assert len(f_ckv) == 2

    deduped = deduplicate_findings(f_ckv)
    assert len(deduped) == 1
    assert deduped[0].tool == "checkov"


def test_scan_missing_path_raises():
    with pytest.raises(ScannerError):
        scan("nonexistent/path/to/tf")
