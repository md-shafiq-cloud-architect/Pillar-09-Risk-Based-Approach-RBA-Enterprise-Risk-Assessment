# Topic: Pre-Broadcast Virtual Asset Wallet Hold & Irreversible Transaction Sanctions Gate
# Keywords/Synonyms: Pre-Broadcast Hold, Sanctions Screening, Irreversible Blockchain, Page 61
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [5]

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
            "Sid": "EnforcePreBroadcastSanctionsHold",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar09/vasp/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def screen_va_transfer_before_broadcast(held_in_internal_wallet: bool, sanctions_list_clear: bool, ssm_client=None):
    verify_account_lock()
    if not held_in_internal_wallet:
        raise ValueError("FATF Page 61 Control: VA transfer must be held in internal wallet prior to irreversible on-chain broadcast")
    if not sanctions_list_clear:
        raise ValueError("SANCTIONS HIT: Wallet address matched designated sanctions list; assets frozen")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/pre-broadcast-hold"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"screened": True, "broadcast_authorized": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"sanctions_gate": "CLEARED_FOR_BROADCAST"}
    except ClientError as exc:
        raise RuntimeError(f"Sanctions hold error: {exc.response['Error']['Code']}") from exc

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
