# Topic: Private Banking & Offshore Trust Beneficial Ownership Unmasking Gate (Section III)
# Keywords/Synonyms: Private Banking, Wealth Management, Offshore Trusts, Secrecy Shield, Beneficial Owner
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [2]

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
            "Sid": "EnforcePrivateBankingBOGate",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar09/banking/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock failed: {account}")
    return account

def verify_private_banking_offshore_trust(uses_offshore_trust: bool, ultimate_bo_verified: bool, source_of_wealth_verified: bool, ssm_client=None):
    verify_account_lock()
    if uses_offshore_trust and not (ultimate_bo_verified and source_of_wealth_verified):
        raise ValueError("FATF Banking Section III Block: Offshore trust in private banking requires full BO & SoW verification")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/private-banking-bo"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"bo_verified": True, "sow_verified": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"private_banking_status": "CLEARED", "offshore_trust_unmasked": uses_offshore_trust}
    except ClientError as exc:
        raise RuntimeError(f"Private banking save error: {exc.response['Error']['Code']}") from exc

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
