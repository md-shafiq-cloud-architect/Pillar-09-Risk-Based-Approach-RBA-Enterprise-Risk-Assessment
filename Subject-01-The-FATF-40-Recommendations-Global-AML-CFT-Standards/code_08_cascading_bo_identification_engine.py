# Topic: FATF INR 10 Three-Step Cascading Beneficial Ownership Identification Engine
# Keywords/Synonyms: Cascading Measures, Beneficial Owner, Senior Managing Official, INR 10
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [2, 5, 7, 11]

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
            "Sid": "ExecuteCascadingBOResolution",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar09/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def resolve_cascading_beneficial_owner(step1_owner_found: bool, step2_other_control_found: bool, step3_senior_official_verified: bool, ssm_client=None):
    verify_account_lock()
    if step1_owner_found:
        resolved_via = "STEP_1_CONTROLLING_OWNERSHIP"
    elif step2_other_control_found:
        resolved_via = "STEP_2_EFFECTIVE_CONTROL"
    elif step3_senior_official_verified:
        resolved_via = "STEP_3_SENIOR_MANAGING_OFFICIAL"
    else:
        raise ValueError("FATF INR 10 Violation: All three cascading BO identification steps failed")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/cascading-bo"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"resolved_via": resolved_via}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"bo_resolution": resolved_via, "compliant": True}
    except ClientError as exc:
        raise RuntimeError(f"Cascading BO error: {exc.response['Error']['Code']}") from exc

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
