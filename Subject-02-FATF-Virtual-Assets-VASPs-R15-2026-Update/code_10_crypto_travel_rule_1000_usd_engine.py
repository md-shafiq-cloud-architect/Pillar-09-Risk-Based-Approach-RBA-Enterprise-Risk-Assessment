# Topic: VASP Travel Rule USD/EUR 1,000+ Immediate & Secure Data Transmission Engine (Rec 16 / INR 15)
# Keywords/Synonyms: Travel Rule, FATF Rec 16, INR 15, TLS X.509, De Minimis, Gas Fee Exemption
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [1, 5, 7, 9, 10, 11]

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
            "Sid": "EnforceVASPTravelRuleEngine",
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

def transmit_vasp_travel_rule(transfer_usd: float, is_miner_gas_fee: bool, full_kyc_payload_attached: bool, tls_encrypted: bool, ssm_client=None):
    verify_account_lock()
    if is_miner_gas_fee:
        return {"travel_rule_status": "EXEMPT_NETWORK_GAS_FEE"}
    if transfer_usd >= 1000.0 and (not full_kyc_payload_attached or not tls_encrypted):
        raise ValueError("FATF Travel Rule Violation: >= USD/EUR 1,000 requires immediate TLS-encrypted originator/beneficiary KYC data")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/travel-rule"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"usd": transfer_usd, "encrypted": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"travel_rule_status": "TRANSMITTED_SECURELY", "amount_usd": transfer_usd}
    except ClientError as exc:
        raise RuntimeError(f"Travel rule error: {exc.response['Error']['Code']}") from exc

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
