# Topic: Tipping-Off Prevention CDD Suspension & Direct FIU STR Filing Gate (Rec 10, 20 & 21)
# Keywords/Synonyms: Tipping-Off, Suspicious Transaction Report, STR, FATF Rec 20, FATF Rec 21
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [2, 5, 7]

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
            "Sid": "EnforceTippingOffPreventionSTR",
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
        raise PermissionError(f"Account lock failed: {account}")
    return account

def handle_suspicious_cdd_without_tipping_off(customer_disclosed_str: bool, cdd_paused_to_avoid_alert: bool, str_filed_promptly: bool, ssm_client=None):
    verify_account_lock()
    if customer_disclosed_str:
        raise ValueError("FATF Rec 21 Violation: Tipping-off customer regarding STR or investigation strictly prohibited")
    if not str_filed_promptly:
        raise ValueError("FATF Rec 20 Violation: Prompt STR filing to FIU mandatory upon suspicion")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/str-tipping-off"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"cdd_paused": cdd_paused_to_avoid_alert, "str_filed": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"str_status": "FILED_CONFIDENTIALLY", "tipping_off_prevented": True}
    except ClientError as exc:
        raise RuntimeError(f"STR save error: {exc.response['Error']['Code']}") from exc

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
