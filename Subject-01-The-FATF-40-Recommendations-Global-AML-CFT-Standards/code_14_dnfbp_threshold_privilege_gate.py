# Topic: DNFBP Sector CDD Thresholds (Casino $3k / Precious Metals $15k) & Privilege Gate (Rec 22-23)
# Keywords/Synonyms: DNFBPs, Casino 3000, Precious Metals 15000, Legal Professional Privilege, Rec 22
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [2, 7, 10]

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
            "Sid": "EnforceDNFBPThresholdControls",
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
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def enforce_dnfbp_cdd_thresholds(sector: str, tx_amount_usd: float, cdd_performed: bool, ssm_client=None):
    verify_account_lock()
    sec = sector.upper()
    if sec == "CASINO" and tx_amount_usd >= 3000.0 and not cdd_performed:
        raise ValueError("FATF Rec 22 Violation: Casino transactions >= USD/EUR 3,000 require mandatory CDD")
    if sec == "PRECIOUS_METALS_STONES" and tx_amount_usd >= 15000.0 and not cdd_performed:
        raise ValueError("FATF Rec 22 Violation: Cash precious metals/stones transactions >= USD/EUR 15,000 require CDD")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/dnfbp-gate"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"sector": sec, "amount": tx_amount_usd}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"dnfbp_compliance": "VERIFIED", "sector": sec}
    except ClientError as exc:
        raise RuntimeError(f"DNFBP save error: {exc.response['Error']['Code']}") from exc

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
