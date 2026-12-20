# Topic: Peer-to-Peer (P2P) Unhosted Wallet Transfer EDD & First-Party Data Collection Guard
# Keywords/Synonyms: Peer-to-Peer, P2P, Unhosted Wallets, Self-Hosted Wallet, EDD, Blockchain Analytics
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [1, 2, 3, 4, 5, 7, 10, 11]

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
            "Sid": "MonitorUnhostedWalletTransfers",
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

def monitor_unhosted_wallet_transfer(counterparty_info_collected_from_customer: bool, blockchain_analytics_cleared: bool, ssm_client=None):
    verify_account_lock()
    if not counterparty_info_collected_from_customer:
        raise ValueError("FATF Page 65 Rule: VASP must collect unhosted wallet counterparty details from its own customer")
    if not blockchain_analytics_cleared:
        raise ValueError("FATF July 2026 Alert: High-risk illicit taint detected on unhosted wallet via blockchain analytics")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/unhosted-wallet"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"customer_data": True, "analytics_clean": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"p2p_transfer_status": "APPROVED_WITH_EDD", "analytics_verified": True}
    except ClientError as exc:
        raise RuntimeError(f"Unhosted wallet error: {exc.response['Error']['Code']}") from exc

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
