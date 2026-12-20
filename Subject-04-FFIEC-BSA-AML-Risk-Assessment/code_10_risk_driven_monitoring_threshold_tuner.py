# Topic: Risk-Driven Transaction Monitoring Threshold & Cadence Tuner (FFIEC Page 3)
# Keywords/Synonyms: Monitoring System, Alert Thresholds, Risk-Based Tuning, FFIEC Page 3
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "TuneMonitoringThresholds",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/ffiec/pillar09/ra/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def tune_monitoring_threshold_by_risk(risk_tier: str, alert_threshold_usd: float, ssm_client=None):
    verify_account_lock()
    tier = risk_tier.upper()
    if tier == "HIGH" and alert_threshold_usd > 5000.0:
        raise ValueError("FFIEC Page 3 Violation: High-risk profile requires tighter monitoring threshold (<= $5,000)")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar09/ra/monitoring-threshold"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"tier": tier, "threshold": alert_threshold_usd}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"monitoring_calibrated": True, "threshold_usd": alert_threshold_usd}
    except ClientError as exc:
        raise RuntimeError(f"Threshold save error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None):
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    for res_type, res_id in reversed(CREATED_RESOURCES):
        if res_type == "ssm":
            try:
                client.delete_parameter(Name=res_id)
            except ClientError:
                pass
    CREATED_RESOURCES.clear()
    return True
