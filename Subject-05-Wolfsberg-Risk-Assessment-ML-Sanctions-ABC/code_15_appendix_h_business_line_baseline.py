# Topic: Appendix H Standard Inherent Risk Baseline Scorer Across Eight Major FI Business Lines
# Keywords/Synonyms: Appendix H, Standard Inherent Risk, Correspondent Banking, Asset Management, Brokerage
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [3]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
APPENDIX_H_BASELINES = {
    "CORRESPONDENT_BANKING": "HIGH",
    "BROKERAGE": "MODERATE_TO_HIGH",
    "COMMERCIAL_BANKING": "MODERATE_TO_HIGH",
    "RETAIL_BANKING": "MODERATE_TO_HIGH",
    "WEALTH_MANAGEMENT": "MODERATE_TO_HIGH",
    "ASSET_MANAGEMENT": "LOW_TO_MODERATE",
    "CREDIT_CARD_BANKING": "LOW_TO_MODERATE",
    "INVESTMENT_BANKING": "LOW_TO_MODERATE",
}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ScoreAppendixHBusinessLines",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/wolfsberg/pillar09/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def get_appendix_h_baseline_rating(business_line: str, ssm_client=None):
    verify_account_lock()
    line = business_line.upper()
    if line not in APPENDIX_H_BASELINES:
        raise ValueError(f"Appendix H Violation: Unrecognized business line {business_line}")
    baseline = APPENDIX_H_BASELINES[line]
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/appendix-h-baseline"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"line": line, "baseline": baseline}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"business_line": line, "appendix_h_baseline": baseline}
    except ClientError as exc:
        raise RuntimeError(f"Baseline save error: {exc.response['Error']['Code']}") from exc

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
