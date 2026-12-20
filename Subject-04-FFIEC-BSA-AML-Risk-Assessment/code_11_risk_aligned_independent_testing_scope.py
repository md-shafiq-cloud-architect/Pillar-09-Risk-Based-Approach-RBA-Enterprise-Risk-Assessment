# Topic: Risk-Aligned Independent BSA/AML Audit Scope & Frequency Lock (FFIEC Page 3)
# Keywords/Synonyms: Independent Testing, Audit Scope, High-Risk Products, FFIEC Page 3
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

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
            "Sid": "VerifyRiskAlignedAuditScope",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/ffiec/pillar09/ra/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def validate_independent_audit_scope(high_risk_lines_covered: bool, auditor_independent: bool, ssm_client=None):
    verify_account_lock()
    if not high_risk_lines_covered or not auditor_independent:
        raise ValueError("FFIEC Page 3 Violation: Independent testing must cover all high-risk products and geographies")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar09/ra/audit-scope"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"high_risk_covered": True, "independent": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"audit_scope_status": "VERIFIED", "independent": True}
    except ClientError as exc:
        raise RuntimeError(f"Audit scope error: {exc.response['Error']['Code']}") from exc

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
