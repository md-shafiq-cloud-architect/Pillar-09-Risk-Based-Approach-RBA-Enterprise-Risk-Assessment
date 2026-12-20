# Topic: Residual Risk vs Risk Appetite & Criminal Liability ("No Too Big To Jail") Gate
# Keywords/Synonyms: Risk Appetite, Reputation Risk, Criminal Liability, Too Big To Jail, Section 8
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
            "Sid": "EnforceRiskAppetiteCap",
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
        raise PermissionError(f"Account lock failed: {account}")
    return account

def enforce_risk_appetite_boundary(residual_exceeds_appetite: bool, risk_reduction_plan_active: bool, ssm_client=None):
    verify_account_lock()
    if residual_exceeds_appetite and not risk_reduction_plan_active:
        raise ValueError("Wolfsberg Q8 Alert: Residual risk exceeds Risk Appetite; immediate risk reduction or exit required")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/risk-appetite-gate"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"within_appetite": not residual_exceeds_appetite}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"appetite_status": "WITHIN_LIMITS" if not residual_exceeds_appetite else "REDUCTION_ENFORCED"}
    except ClientError as exc:
        raise RuntimeError(f"Appetite save error: {exc.response['Error']['Code']}") from exc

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
