# Topic: Shell Bank Relationship Prohibition & Cross-Border Correspondent Banking Guard (Rec 13)
# Keywords/Synonyms: Shell Bank, Correspondent Banking, Payable-Through Accounts, FATF Rec 13
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [2, 6, 10]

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
            "Sid": "EnforceRec13CorrespondentGuard",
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

def validate_correspondent_bank_relationship(has_physical_mind_and_management: bool, permits_shell_bank_use: bool, senior_mgmt_approved: bool, ssm_client=None):
    verify_account_lock()
    if not has_physical_mind_and_management or permits_shell_bank_use:
        raise ValueError("FATF Rec 13 Violation: Relationships with Shell Banks or respondents serving Shell Banks prohibited")
    if not senior_mgmt_approved:
        raise ValueError("FATF Rec 13 Violation: Senior management approval mandatory for cross-border correspondent banking")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/correspondent-bank"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"shell_bank_blocked": True, "approved": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"correspondent_status": "APPROVED", "shell_bank_free": True}
    except ClientError as exc:
        raise RuntimeError(f"Correspondent save error: {exc.response['Error']['Code']}") from exc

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
