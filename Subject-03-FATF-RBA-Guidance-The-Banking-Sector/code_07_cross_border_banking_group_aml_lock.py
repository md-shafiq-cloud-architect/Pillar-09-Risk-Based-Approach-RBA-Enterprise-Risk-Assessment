# Topic: Cross-Border Banking Group-Wide AML/CFT Control & BCBS Supervisor Info-Sharing Lock
# Keywords/Synonyms: Group-Wide Controls, Cross-Border Branches, BCBS July 2020, Section III-C
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [2, 5]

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
            "Sid": "EnforceGroupWideBankingAML",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar09/banking/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account check failed: {account}")
    return account

def verify_group_wide_aml_alignment(subsidiary_meets_home_standard: bool, prudential_aml_exchange_active: bool, ssm_client=None):
    verify_account_lock()
    if not subsidiary_meets_home_standard:
        raise ValueError("FATF Section III-C Violation: Foreign branches/subsidiaries must apply home-country AML standard")
    if not prudential_aml_exchange_active:
        raise ValueError("BCBS July 2020 Rule: Prudential and AML/CFT supervisory information exchange mandatory")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/group-aml"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"group_aligned": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"group_aml_status": "UNIFORM_COMPLIANT"}
    except ClientError as exc:
        raise RuntimeError(f"Group AML error: {exc.response['Error']['Code']}") from exc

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
