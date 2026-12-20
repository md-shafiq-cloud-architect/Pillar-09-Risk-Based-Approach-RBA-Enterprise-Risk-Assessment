# Topic: ISO 20022 Payment Transparency, LEI & Confirmation of Payee Gate (FATF Rec 16)
# Keywords/Synonyms: Payment Transparency, ISO 20022, Debtor, Creditor, LEI, Confirmation of Payee, Rec 16
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [2, 6, 7, 11]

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
            "Sid": "EnforceRec16PaymentTransparency",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def validate_cross_border_payment_transparency(amount_usd: float, full_debtor_creditor_present: bool, beneficiary_name_account_aligned: bool, ssm_client=None):
    verify_account_lock()
    if amount_usd >= 1000.0 and not full_debtor_creditor_present:
        raise ValueError("FATF Rec 16 Violation: Cross-border transfer >= USD/EUR 1,000 requires full Debtor/Creditor & LEI/Address data")
    if not beneficiary_name_account_aligned:
        raise ValueError("FATF INR 16 Alert: Beneficiary name and account number alignment check failed")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/rec16-transparency"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"amount": amount_usd, "aligned": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"payment_transparency": "VERIFIED", "iso20022_compliant": True}
    except ClientError as exc:
        raise RuntimeError(f"Rec 16 save error: {exc.response['Error']['Code']}") from exc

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
