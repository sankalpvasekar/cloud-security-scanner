# Cloud Security Posture Scanner

Finds common AWS misconfigurations and produces a scored HTML report.

| Rule | Check |
|---|---|
| S3-001 / S3-002 | Public access not blocked / no default encryption |
| EC2-001 | SSH, RDP or database ports open to the internet |
| IAM-001 / IAM-002 | Console user without MFA / access key older than 90 days |

## Run (demo data, no AWS account)
    python main.py
Open `report.html`.

## Run on AWS
    pip install -r requirements.txt
    aws configure
    python main.py --live
Use a read-only identity (for example the SecurityAudit managed policy). Never commit keys.

## Test
    pip install pytest
    python -m pytest

## Architecture
Collector (boto3 or JSON) -> rule engine -> score -> HTML report

## Limitations
Checks bucket-level S3 settings only, one EC2 region, and a simple scoring scheme.

## Future work
CloudTrail checks, multi-region scanning, dashboard.
