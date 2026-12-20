# Topic: Section 6.2.1 AML Unit Override Justification & Senior Sign-Off Audit Guard
# Keywords/Synonyms: AML Unit Override, Section 6.2.1, Rating Adjustment, Governance Trail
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
            "Sid": "AuditAMLUnitOverrides",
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

def authorize_aml_unit_override(override_requested: bool, documented_rationale: str, senior_compliance_approved: bool, ssm_client=None):
    verify_account_lock()
    if override_requested and (not documented_rationale or not senior_compliance_approved):
        raise ValueError("Wolfsberg Section 6.2.1 Violation: AML Unit Override requires written rationale and senior sign-off")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/aml-override"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"override": override_requested, "approved": senior_compliance_approved}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"override_status": "AUTHORIZED" if override_requested else "NO_OVERRIDE"}
    except ClientError as exc:
        raise RuntimeError(f"Override save error: {exc.response['Error']['Code']}") from exc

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
