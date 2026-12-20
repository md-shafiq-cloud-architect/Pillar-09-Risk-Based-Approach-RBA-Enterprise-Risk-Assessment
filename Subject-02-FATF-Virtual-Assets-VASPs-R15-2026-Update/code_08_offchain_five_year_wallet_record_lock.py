# Topic: Off-Chain Five-Year VASP Recordkeeping Lock (Public Keys & Account Attribution)
# Keywords/Synonyms: Off-Chain Recordkeeping, Public Blockchain Ledger, 5-Year Retention, Rec 11
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [4]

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
            "Sid": "EnforceOffChainVASPRetention",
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
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def enforce_offchain_vasp_recordkeeping(relies_only_on_public_chain: bool, offchain_retention_years: int, ssm_client=None):
    verify_account_lock()
    if relies_only_on_public_chain:
        raise ValueError("FATF Page 52 Violation: Relying solely on public blockchain ledger does not satisfy Rec 11")
    if offchain_retention_years < 5:
        raise ValueError("FATF Rec 11 Violation: Off-chain customer and wallet attribution records require >= 5 years retention")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/offchain-records"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"offchain": True, "years": offchain_retention_years}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"recordkeeping_status": "COMPLIANT", "retention_years": offchain_retention_years}
    except ClientError as exc:
        raise RuntimeError(f"Recordkeeping error: {exc.response['Error']['Code']}") from exc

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
