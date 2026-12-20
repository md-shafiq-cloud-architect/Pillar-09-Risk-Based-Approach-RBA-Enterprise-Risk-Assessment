# Topic: Bearer Shares Prohibition & Nominee Director/Shareholder Registry Lock (Rec 24 & 25)
# Keywords/Synonyms: Bearer Shares, Nominee Director, Nominator, Company Registry, Oct 2026 Rec 24
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [2, 7, 8, 10, 11]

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
            "Sid": "EnforceRec24RegistryTransparency",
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

def enforce_corporate_registry_transparency(new_bearer_shares_issued: bool, nominator_identity_disclosed: bool, central_registry_updated: bool, ssm_client=None):
    verify_account_lock()
    if new_bearer_shares_issued:
        raise ValueError("FATF INR 24 Violation: Issuance of new bearer shares or bearer share warrants prohibited")
    if not nominator_identity_disclosed or not central_registry_updated:
        raise ValueError("FATF Oct 2026 Rec 24 Violation: Nominee nominator disclosure and central BO registry update mandatory")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/rec24-registry"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"bearer_banned": True, "registry_synced": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"entity_transparency": "COMPLIANT", "registry_verified": True}
    except ClientError as exc:
        raise RuntimeError(f"Registry save error: {exc.response['Error']['Code']}") from exc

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
