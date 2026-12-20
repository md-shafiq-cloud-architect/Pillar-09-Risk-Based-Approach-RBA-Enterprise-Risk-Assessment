# Topic: FATF Rec 8 Proportionate NPO Oversight & UNSCR 2664 Humanitarian Aid Shield
# Keywords/Synonyms: Non-Profit Organisations, NPOs, FATF Rec 8, UNSCR 2664, Humanitarian Exemption
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [1, 5]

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
            "Sid": "ProtectLegitimateNPOHumanitarianAid",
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

def evaluate_npo_humanitarian_flow(blanket_npo_ban_applied: bool, legitimate_humanitarian_relief: bool, ssm_client=None):
    verify_account_lock()
    if blanket_npo_ban_applied:
        raise ValueError("FATF Rec 8 & UNSCR 2664 Violation: Blanket de-risking of legitimate NPOs prohibited")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/npo-humanitarian"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"humanitarian": legitimate_humanitarian_relief}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"npo_oversight": "RISK_BASED_PROPORTIONATE", "humanitarian_protected": legitimate_humanitarian_relief}
    except ClientError as exc:
        raise RuntimeError(f"NPO guard error: {exc.response['Error']['Code']}") from exc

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
