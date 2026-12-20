# Topic: Targeted Financial Sanctions "Without Delay" Freeze Gate (UNSCR 1267 / 1373 / 1718)
# Keywords/Synonyms: Without Delay, UNSCR 1267, UNSCR 1373, Targeted Financial Sanctions, Rec 6
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [1, 4, 5, 11]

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
            "Sid": "EnforceWithoutDelayFreeze",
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
        raise PermissionError(f"Account lock failed: {account}")
    return account

def enforce_without_delay_tfs_freeze(hours_since_un_designation: float, assets_frozen: bool, ssm_client=None):
    verify_account_lock()
    if hours_since_un_designation > 24.0 or not assets_frozen:
        raise ValueError("FATF Rec 6/7 Violation: UN designated assets must be frozen without delay (within hours)")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/tfs-without-delay"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"frozen": True, "hours": hours_since_un_designation}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"tfs_freeze": "IMMEDIATE_COMPLIANT", "response_hours": hours_since_un_designation}
    except ClientError as exc:
        raise RuntimeError(f"TFS freeze error: {exc.response['Error']['Code']}") from exc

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
