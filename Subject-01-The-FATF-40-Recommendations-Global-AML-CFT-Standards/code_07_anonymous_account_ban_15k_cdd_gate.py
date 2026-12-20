# Topic: Anonymous Account Ban & Occasional Transaction >15,000 USD/EUR CDD Gate (Rec 9 & 10)
# Keywords/Synonyms: Anonymous Accounts, Fictitious Names, 15000 Threshold, FATF Rec 9, FATF Rec 10
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [1, 2, 6]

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
            "Sid": "EnforceRec10AnonymousBanAnd15kGate",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def enforce_rec10_account_and_threshold(is_anonymous_or_fictitious: bool, occasional_tx_usd: float, cdd_completed: bool, ssm_client=None):
    verify_account_lock()
    if is_anonymous_or_fictitious:
        raise ValueError("FATF Rec 10 Violation: Anonymous or obviously fictitious-name accounts strictly prohibited")
    if occasional_tx_usd >= 15000.0 and not cdd_completed:
        raise ValueError("FATF Rec 10(b) Violation: CDD mandatory for occasional transactions >= USD/EUR 15,000")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/rec10-gate"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"tx_usd": occasional_tx_usd, "cdd": cdd_completed}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"rec10_status": "COMPLIANT", "cdd_verified": cdd_completed}
    except ClientError as exc:
        raise RuntimeError(f"Rec 10 save error: {exc.response['Error']['Code']}") from exc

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
