# Topic: VASP USD/EUR 1,000 Occasional Transaction CDD & IP/Device/TxHash Telemetry Gate
# Keywords/Synonyms: VASP CDD, 1000 USD Threshold, IP Address, Device Identifier, Transaction Hash
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [1, 4, 6]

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
            "Sid": "EnforceVASP1000CDDTelemetry",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def enforce_vasp_cdd_and_telemetry(tx_usd: float, kyc_verified: bool, ip_address: str, wallet_address: str, tx_hash: str, ssm_client=None):
    verify_account_lock()
    if tx_usd >= 1000.0 and not kyc_verified:
        raise ValueError("FATF INR 15 Violation: Full CDD mandatory for occasional VA transactions >= USD/EUR 1,000")
    if not ip_address or not wallet_address or not tx_hash:
        raise ValueError("FATF Part Four Violation: IP address, wallet address, and transaction hash must be captured")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/cdd-telemetry"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"tx_usd": tx_usd, "wallet": wallet_address}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"vasp_cdd": "VERIFIED", "telemetry_logged": True}
    except ClientError as exc:
        raise RuntimeError(f"CDD telemetry error: {exc.response['Error']['Code']}") from exc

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
