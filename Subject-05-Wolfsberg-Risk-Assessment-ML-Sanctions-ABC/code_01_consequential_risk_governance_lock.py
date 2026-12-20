# Topic: Wolfsberg Annual Consequential Risk Assessment & Senior Management Ownership Lock
# Keywords/Synonyms: Consequential Risk, Annual Risk Assessment, Senior Management Ownership, Wolfsberg FAQ
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceWolfsbergGovernanceLock",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/wolfsberg/pillar09/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_enterprise_risk_governance(months_since_last_review: int, business_line_owner_signed: bool, covers_ml_sanctions_abc: bool, ssm_client=None):
    verify_account_lock()
    if months_since_last_review in range(13, 120):
        raise ValueError("Wolfsberg Q2 Violation: Enterprise-wide risk assessment must occur at least annually (<=12 months)")
    if not business_line_owner_signed or not covers_ml_sanctions_abc:
        raise ValueError("Wolfsberg Q4/Q5 Violation: Business line ownership and ML/Sanctions/ABC scope required")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/governance-lock"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"annual": True, "scope": "ML_SANCTIONS_ABC"}), Type="String", Overwrite=True)
        if ("ssm", param_name) not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(("ssm", param_name))
        return {"governance_status": "COMPLIANT", "owner": "SENIOR_MGMT_AND_BUSINESS"}
    except ClientError as exc:
        raise RuntimeError(f"SSM error: {exc.response['Error']['Code']}") from exc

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
