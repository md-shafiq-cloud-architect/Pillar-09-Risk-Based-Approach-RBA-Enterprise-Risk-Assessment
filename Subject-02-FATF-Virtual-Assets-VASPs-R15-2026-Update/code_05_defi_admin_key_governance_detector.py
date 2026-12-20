# Topic: DeFi & DApp Administrative Key / Owner Control VASP Accountability Detector
# Keywords/Synonyms: DeFi, DApps, Administrative Key, Owner Control, Decentralisation Illusion, July 2026
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [3, 10, 11]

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
            "Sid": "DetectDeFiControllingOperators",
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
        raise PermissionError(f"Account lock failed: {account}")
    return account

def evaluate_defi_vasp_liability(holds_admin_keys_or_fees: bool, registered_as_vasp: bool, ssm_client=None):
    verify_account_lock()
    if holds_admin_keys_or_fees and not registered_as_vasp:
        raise ValueError("FATF DeFi Rule Violation: Creators/operators holding admin keys or fees are VASPs and must register")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/defi-governance"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"admin_control": holds_admin_keys_or_fees, "registered": registered_as_vasp}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"defi_compliance": "VERIFIED", "vasp_obligated": holds_admin_keys_or_fees}
    except ClientError as exc:
        raise RuntimeError(f"DeFi governance error: {exc.response['Error']['Code']}") from exc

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
