# Topic: High-Risk Geographic Location & Cross-Border Corridor Volume Analyzer (Pages 1-2)
# Keywords/Synonyms: Geographic Locations, High-Risk Jurisdictions, Corridor Volume, FFIEC Page 1-2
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
            "Sid": "AnalyzeGeographicCorridorRisk",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def score_geographic_corridor_risk(high_risk_jurisdiction_tx_count: int, edd_corridor_controls_active: bool, ssm_client=None):
    verify_account_lock()
    if high_risk_jurisdiction_tx_count > 0 and not edd_corridor_controls_active:
        raise ValueError("FFIEC Geographic Risk Violation: High-risk corridor activity requires active EDD controls")
    geo_risk = "HIGH" if high_risk_jurisdiction_tx_count >= 10 else "MODERATE_OR_LOW"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar09/ra/geo-corridor"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"tx_count": high_risk_jurisdiction_tx_count, "risk": geo_risk}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"geographic_risk": geo_risk, "edd_active": edd_corridor_controls_active}
    except ClientError as exc:
        raise RuntimeError(f"Geo corridor error: {exc.response['Error']['Code']}") from exc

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
