# Topic: Event-Driven Risk Assessment Refresh Trigger via EventBridge (New Products & M&A - Page 2)
# Keywords/Synonyms: Updating Risk Assessment, New Products, Mergers and Acquisitions, EventBridge
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "EmitRiskRefreshEvent", "Effect": "Allow", "Action": ["events:PutEvents"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def verify_risk_assessment_currency(new_product_launched: bool, merger_or_acquisition_occurred: bool, assessment_updated: bool, events_client=None):
    verify_account_lock()
    material_change = new_product_launched or merger_or_acquisition_occurred
    if material_change and not assessment_updated:
        raise ValueError("FFIEC Page 2 Violation: Risk assessment must be updated upon new product launch or M&A")
    client = events_client or boto3.client("events", region_name=AWS_REGION)
    try:
        client.put_events(Entries=[{"Source": "ffiec.pillar09.refresh", "DetailType": "RiskAssessmentRefreshed", "Detail": json.dumps({"updated": True})}])
        CREATED_RESOURCES.append(("events", "RiskAssessmentRefreshed"))
        return {"assessment_currency": "CURRENT", "refresh_triggered": material_change}
    except ClientError as exc:
        raise RuntimeError(f"EventBridge error: {exc.response['Error']['Code']}") from exc

def cleanup_resources():
    CREATED_RESOURCES.clear()
    return True
