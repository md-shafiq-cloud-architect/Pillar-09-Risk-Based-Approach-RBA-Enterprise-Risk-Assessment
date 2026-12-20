# Topic: Event-Driven Risk Assessment Refresh Trigger (New Products & M&A - Page 2)
# Keywords/Synonyms: Updating Risk Assessment, New Products, Mergers and Acquisitions, M&A Trigger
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
            "Sid": "EnforceEventDrivenRiskRefresh",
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
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def verify_risk_assessment_currency(new_product_launched: bool, merger_or_acquisition_occurred: bool, assessment_updated: bool, ssm_client=None):
    verify_account_lock()
    material_change = new_product_launched or merger_or_acquisition_occurred
    if material_change and not assessment_updated:
        raise ValueError("FFIEC Page 2 Violation: Risk assessment must be updated upon new product launch or M&A")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar09/ra/event-refresh"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"material_change": material_change, "updated": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"assessment_currency": "CURRENT", "refresh_triggered": material_change}
    except ClientError as exc:
        raise RuntimeError(f"Refresh trigger error: {exc.response['Error']['Code']}") from exc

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
