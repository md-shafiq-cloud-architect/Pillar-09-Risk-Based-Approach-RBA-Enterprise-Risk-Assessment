# Topic: Proliferation Financing (FATF Rec 7) Zero-Exemption & Sanctions Evasion Lock
# Keywords/Synonyms: Proliferation Financing, FATF Rec 7, WMD, Sanctions Evasion, Zero Exemption
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [1, 3, 4]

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
            "Sid": "EnforceRec7ZeroExemption",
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

def enforce_pf_sanctions_zero_exemption(rba_exemption_requested: bool, pf_screening_active: bool, ssm_client=None):
    verify_account_lock()
    if rba_exemption_requested:
        raise ValueError("FATF INR 1 & Rec 7 Violation: RBA exemptions never apply to Targeted Financial Sanctions for PF")
    if not pf_screening_active:
        raise ValueError("FATF Rec 7 Violation: Proliferation Financing sanctions screening mandatory")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/pf-zero-exemption"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"rec7": "STRICT_ZERO_EXEMPTION"}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"pf_compliance": "ENFORCED", "exemption_permitted": False}
    except ClientError as exc:
        raise RuntimeError(f"PF lock save error: {exc.response['Error']['Code']}") from exc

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
