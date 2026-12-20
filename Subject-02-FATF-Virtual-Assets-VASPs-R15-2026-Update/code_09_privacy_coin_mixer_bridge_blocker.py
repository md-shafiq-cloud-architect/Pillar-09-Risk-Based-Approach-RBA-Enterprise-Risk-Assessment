# Topic: Anonymity-Enhanced Cryptocurrencies (AECs), Mixers & Cross-Chain Bridge Risk Blocker
# Keywords/Synonyms: Privacy Coins, AECs, Mixers, Tumblers, Cross-Chain Bridges, Rec 15
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [5, 7, 10]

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
            "Sid": "BlockUnmitigatedObfuscationTools",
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

def evaluate_obfuscation_tool_risk(uses_mixer_or_aec: bool, aml_traceability_mitigated: bool, ssm_client=None):
    verify_account_lock()
    if uses_mixer_or_aec and not aml_traceability_mitigated:
        raise ValueError("FATF Page 55 & July 2026 Block: Unmitigated AECs, mixers, or cross-chain obfuscation prohibited")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/obfuscation-guard"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"traceable": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"traceability_status": "VERIFIED", "obfuscation_blocked": uses_mixer_or_aec}
    except ClientError as exc:
        raise RuntimeError(f"Obfuscation guard error: {exc.response['Error']['Code']}") from exc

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
