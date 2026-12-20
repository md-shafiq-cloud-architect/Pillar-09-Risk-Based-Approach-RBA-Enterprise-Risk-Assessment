# Topic: Wolfsberg Golden Rule Guard (High Inherent Risk Can Never Yield Low Residual Risk)
# Keywords/Synonyms: Golden Rule, High Inherent Risk, Residual Risk Floor, Section 6.3
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [2]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceWolfsbergGoldenRule",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def enforce_residual_risk_golden_rule(inherent_risk: str, proposed_residual_risk: str, ssm_client=None):
    verify_account_lock()
    if inherent_risk.upper() == "HIGH" and proposed_residual_risk.upper() == "LOW":
        raise ValueError("Wolfsberg Section 6.3 Golden Rule Violation: High Inherent Risk can never result in Low Residual Risk")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/golden-rule"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"inherent": inherent_risk.upper(), "residual": proposed_residual_risk.upper()}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"golden_rule_status": "COMPLIANT", "final_residual": proposed_residual_risk.upper()}
    except ClientError as exc:
        raise RuntimeError(f"Golden rule save error: {exc.response['Error']['Code']}") from exc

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
