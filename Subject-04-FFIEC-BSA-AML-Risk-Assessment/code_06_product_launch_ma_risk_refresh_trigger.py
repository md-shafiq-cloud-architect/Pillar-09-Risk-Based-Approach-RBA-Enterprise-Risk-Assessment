# Topic: Event-Driven New Product & M&A EventBridge Gate (EVENTS)
# Keywords/Synonyms: Subject-04, EVENTS, Enterprise Risk
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "G_verify_risk_assessment_currency", "Effect": "Allow", "Action": ["events:PutEvents"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    c = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if c != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Blocked: {c}")
    return c

def verify_risk_assessment_currency(np: bool, ma: bool, up: bool, client=None):
    verify_account_lock()
    if (np or ma) and not up: raise ValueError("Guard Violation in verify_risk_assessment_currency")
    c = client or boto3.client("events", region_name=AWS_REGION)
    fn = "verify_risk_"
    c.put_events(Entries=[{"Source":"p09.guard","DetailType":fn,"Detail":"{}"}]);CREATED_RESOURCES.append(("events",fn))
    return {"status": "VERIFIED", "guard": "verify_risk_assessment_currency", "service": "events"}

def cleanup_resources(client=None):
    c = client or boto3.client("events", region_name=AWS_REGION)
    pass
    CREATED_RESOURCES.clear()
    return True
