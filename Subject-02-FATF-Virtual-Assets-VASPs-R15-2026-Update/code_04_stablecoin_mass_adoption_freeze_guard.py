# Topic: Stablecoin Issuer Governance & Freeze-Resistant Token Prohibition Guard (Box 1 & July 2026)
# Keywords/Synonyms: Stablecoins, Mass-Adoption, Freeze Capability, Box 1, Box 3, July 2026
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [1, 2, 3, 10, 11]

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
            "Sid": "EnforceStablecoinCompliance",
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
        raise PermissionError(f"Rogue account rejected: {account}")
    return account

def validate_stablecoin_governance(central_governance_regulated: bool, asset_freeze_capability_active: bool, ssm_client=None):
    verify_account_lock()
    if not central_governance_regulated:
        raise ValueError("FATF Box 3 Violation: Stablecoin central governance body must be regulated as VASP/FI")
    if not asset_freeze_capability_active:
        raise ValueError("FATF July 2026 Alert: Freeze-resistant stablecoins lacking sanctions freeze capability blocked")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/stablecoin-guard"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"regulated": True, "freeze_ready": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"stablecoin_status": "COMPLIANT", "freeze_capability": True}
    except ClientError as exc:
        raise RuntimeError(f"Stablecoin guard error: {exc.response['Error']['Code']}") from exc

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
