# Topic: Mandatory Banking RBA, Non-Zero-Failure Principle & Minimum SDD Floor
# Keywords/Synonyms: Banking RBA, Zero Failure Fallacy, Simplified Due Diligence, FATF Rec 1
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [1, 2]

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
            "Sid": "EnforceBankingRBAFloor",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar09/banking/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_banking_rba_floor(risk_level: str, control_tier: str, ssm_client=None):
    verify_account_lock()
    risk = risk_level.upper()
    ctrl = control_tier.upper()
    if risk == "LOW" and ctrl == "NONE":
        raise ValueError("FATF Banking RBA Violation: Low risk permits Simplified DD (SDD), never complete control removal")
    if risk == "HIGH" and ctrl != "EDD":
        raise ValueError("FATF Rec 1/10 Violation: High banking risk requires Enhanced Due Diligence (EDD)")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/rba-floor"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"risk": risk, "control": ctrl}), Type="String", Overwrite=True)
        if ("ssm", param_name) not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(("ssm", param_name))
        return {"rba_status": "COMPLIANT", "control_applied": ctrl}
    except ClientError as exc:
        raise RuntimeError(f"SSM error: {exc.response['Error']['Code']}") from exc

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
