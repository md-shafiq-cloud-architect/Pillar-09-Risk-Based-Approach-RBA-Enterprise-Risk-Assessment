# Topic: Appendix E Unsolicited Walk-In & Non-Face-to-Face EventBridge Guard (EVENTS)
# Keywords/Synonyms: Wolfsberg Risk Assessment, EVENTS, Enterprise Risk, Pillar 09
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [2]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "Guard_evaluate_appendix_e_channel", "Effect": "Allow", "Action": ["events:PutEvents"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def evaluate_appendix_e_channel(walkin: bool, non_f2f: bool, liveness: bool, client=None):
    verify_account_lock()
    if non_f2f and not liveness:
        raise ValueError("Wolfsberg Compliance Guard Violation in evaluate_appendix_e_channel")
    c = client or boto3.client("events", region_name=AWS_REGION)
    fn = "evaluate_app"
    try:
        c.put_events(Entries=[{"Source":"wolfsberg.p09","DetailType":fn,"Detail":"{}"}]);CREATED_RESOURCES.append(("events",fn))
        return {"status": "VERIFIED", "guard": "evaluate_appendix_e_channel", "service": "events"}
    except ClientError as exc:
        raise RuntimeError(f"EVENTS error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(client=None):
    c = client or boto3.client("events", region_name=AWS_REGION)
    pass
    CREATED_RESOURCES.clear()
    return True
