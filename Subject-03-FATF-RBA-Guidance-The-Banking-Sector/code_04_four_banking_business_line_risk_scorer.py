# Topic: Four Banking Business Line Risk Profiler (Retail, Corporate, Wealth, Correspondent - Box 2)
# Keywords/Synonyms: Retail Banking, Corporate Investment Banking, Wealth Management, Correspondent, Box 2
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [2]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
BUSINESS_LINE_BASE_RISK = {"RETAIL_BANKING": "LOW_TO_MEDIUM", "CORPORATE_INVESTMENT": "MEDIUM_TO_HIGH", "WEALTH_MANAGEMENT": "HIGH", "CORRESPONDENT_BANKING": "HIGH"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ScoreBankingBusinessLines",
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
        raise PermissionError(f"Rogue account rejected: {account}")
    return account

def score_banking_business_line(business_line: str, ssm_client=None):
    verify_account_lock()
    line = business_line.upper()
    if line not in BUSINESS_LINE_BASE_RISK:
        raise ValueError(f"Unknown banking business line: {business_line}")
    inherent_risk = BUSINESS_LINE_BASE_RISK[line]
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/business-line-risk"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"line": line, "risk": inherent_risk}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"business_line": line, "inherent_risk": inherent_risk}
    except ClientError as exc:
        raise RuntimeError(f"Business line save error: {exc.response['Error']['Code']}") from exc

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
