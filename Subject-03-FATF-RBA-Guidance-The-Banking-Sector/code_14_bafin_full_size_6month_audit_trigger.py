# Topic: BaFin Full-Size 6-Month New Customer File Audit Escalation Trigger (Annex 1 Page 40)
# Keywords/Synonyms: Full-Size Check, 6-Month Audit, BaFin Intensity, CDD Deficiency Escalation
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [4]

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
            "Sid": "TriggerFullSizeCustomerAudit",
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
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def evaluate_audit_intensity_escalation(major_cdd_deficiency_found: bool, full_6_month_population_audited: bool, ssm_client=None):
    verify_account_lock()
    if major_cdd_deficiency_found and not full_6_month_population_audited:
        raise ValueError("BaFin Intensity Rule: Major CDD deficiency requires full-size check of all new files from past 6 months")
    audit_scope = "FULL_6_MONTH_POPULATION" if major_cdd_deficiency_found else "STANDARD_RISK_SAMPLE"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/audit-intensity"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"scope": audit_scope}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"audit_scope": audit_scope, "compliant": True}
    except ClientError as exc:
        raise RuntimeError(f"Audit intensity error: {exc.response['Error']['Code']}") from exc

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
