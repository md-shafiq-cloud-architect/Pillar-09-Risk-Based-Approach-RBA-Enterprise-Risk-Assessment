# Topic: Financial Inclusion Proven Low-Risk SDD Gate (FATF Banking Guidance & June 2025 Update)
# Keywords/Synonyms: Financial Inclusion, Financially Excluded, Proven Low Risk, SDD, June 2025
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [1, 2]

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
            "Sid": "ManageFinancialInclusionSDD",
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
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def evaluate_financial_inclusion_sdd(previously_unbanked: bool, proven_low_risk_assessment: bool, ssm_client=None):
    verify_account_lock()
    if previously_unbanked and not proven_low_risk_assessment:
        raise ValueError("FATF Page 10 Rule: Financial exclusion alone does not automatically equate to low ML/TF risk")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/inclusion-sdd"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"sdd_eligible": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"inclusion_sdd": "APPROVED", "risk_verified": True}
    except ClientError as exc:
        raise RuntimeError(f"Inclusion SDD error: {exc.response['Error']['Code']}") from exc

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
