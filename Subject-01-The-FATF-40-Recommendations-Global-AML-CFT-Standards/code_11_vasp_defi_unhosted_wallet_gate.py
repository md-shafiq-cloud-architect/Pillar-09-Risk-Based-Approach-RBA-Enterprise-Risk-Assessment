# Topic: VASP Licensing, USD/EUR 1,000 Travel Rule & DeFi/Unhosted Wallet Risk Gate (Rec 15)
# Keywords/Synonyms: VASP, Virtual Assets, Travel Rule 1000, DeFi, Unhosted Wallets, FATF Rec 15
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [2, 6, 11]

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
            "Sid": "EnforceVASPTravelRuleAndDeFi",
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
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def enforce_vasp_and_defi_controls(vasp_licensed: bool, tx_amount_usd: float, travel_rule_transmitted: bool, unhosted_wallet_mitigated: bool, ssm_client=None):
    verify_account_lock()
    if not vasp_licensed:
        raise ValueError("FATF Rec 15 Violation: Unlicensed or unregistered VASP operation prohibited")
    if tx_amount_usd >= 1000.0 and not travel_rule_transmitted:
        raise ValueError("FATF INR 15 Violation: Travel Rule originator/beneficiary data mandatory >= USD/EUR 1,000")
    if not unhosted_wallet_mitigated:
        raise ValueError("FATF June 2026 Rec 15 Alert: Unhosted wallet / DeFi bridge risk mitigation required")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp-rec15"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"tx_usd": tx_amount_usd, "travel_rule": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"vasp_compliance": "VERIFIED", "travel_rule_active": True}
    except ClientError as exc:
        raise RuntimeError(f"VASP save error: {exc.response['Error']['Code']}") from exc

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
