# Topic: Appendix E Unsolicited Walk-In & Non-F2F EventBridge Guard (EVENTS)
# Keywords/Synonyms: Subject-05, EVENTS, Enterprise Risk
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05
# Linked Notes: Subject-05 -> Notes [2]

import json, os, boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "G_evaluate_appendix_e_channel", "Effect": "Allow", "Action": ["events:PutEvents"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    c = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if c != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Blocked: {c}")
    return c

def evaluate_appendix_e_channel(wk: bool, nf: bool, lv: bool, client=None):
    verify_account_lock()
    if nf and not lv: raise ValueError("Guard Violation in evaluate_appendix_e_channel")
    c = client or boto3.client("events", region_name=AWS_REGION)
    fn = "evaluate_app"
    c.put_events(Entries=[{"Source":"p09.guard","DetailType":fn,"Detail":"{}"}]);CREATED_RESOURCES.append(("events",fn))
    return {"status": "VERIFIED", "guard": "evaluate_appendix_e_channel", "service": "events"}

def cleanup_resources(client=None):
    c = client or boto3.client("events", region_name=AWS_REGION)
    pass
    CREATED_RESOURCES.clear()
    return True
