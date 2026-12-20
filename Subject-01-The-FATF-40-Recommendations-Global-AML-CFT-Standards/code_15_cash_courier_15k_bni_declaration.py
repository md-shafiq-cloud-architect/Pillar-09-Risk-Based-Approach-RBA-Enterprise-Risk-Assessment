# Topic: Cross-Border Cash Courier & BNI >15,000 USD/EUR Declaration & Seizure Gate (FATF Rec 32)
# Keywords/Synonyms: Cash Couriers, Bearer Negotiable Instruments, BNIs, 15000 Limit, FATF Rec 32
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [2, 9]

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
            "Sid": "EnforceRec32CashCourierGate",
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
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def verify_cross_border_cash_bni_declaration(total_currency_bni_usd: float, truthful_declaration_filed: bool, ssm_client=None):
    verify_account_lock()
    if total_currency_bni_usd > 15000.0 and not truthful_declaration_filed:
        raise ValueError("FATF Rec 32 Seizure Trigger: Undeclared or falsely declared cash/BNIs > USD/EUR 15,000")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/rec32-cash-courier"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"amount": total_currency_bni_usd, "declared": truthful_declaration_filed}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"customs_clearance": "APPROVED", "amount_usd": total_currency_bni_usd}
    except ClientError as exc:
        raise RuntimeError(f"Courier save error: {exc.response['Error']['Code']}") from exc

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
