# Topic: Ex Parte Asset Freeze & Non-Conviction Based Confiscation Engine (FATF Rec 3 & 4)
# Keywords/Synonyms: Asset Recovery, Ex Parte Freeze, Non-Conviction Based Confiscation, FATF Rec 4
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [1, 3]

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
            "Sid": "ExecuteExParteAssetFreeze",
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
        raise PermissionError(f"Rogue account rejected: {account}")
    return account

def execute_ex_parte_asset_freeze(prior_notice_sent: bool, third_party_nominee_covered: bool, ssm_client=None):
    verify_account_lock()
    if prior_notice_sent:
        raise ValueError("FATF INR 4 Violation: Prior notice to suspect compromises ex parte asset freeze")
    if not third_party_nominee_covered:
        raise ValueError("FATF INR 4 Violation: Freeze order must cover assets held by third-party nominees")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/asset-freeze"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"ex_parte": True, "nominees_covered": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"freeze_status": "EXECUTED_EX_PARTE", "asset_recovery_ready": True}
    except ClientError as exc:
        raise RuntimeError(f"Asset freeze error: {exc.response['Error']['Code']}") from exc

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
