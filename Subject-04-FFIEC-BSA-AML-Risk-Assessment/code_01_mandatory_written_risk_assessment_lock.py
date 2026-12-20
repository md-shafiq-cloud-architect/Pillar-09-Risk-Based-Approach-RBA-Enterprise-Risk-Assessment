# Topic: Mandatory Written BSA/AML Risk Assessment KMS Lock (KMS)
# Keywords/Synonyms: Subject-04, KMS, Enterprise Risk
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "G_enforce_written_risk_assessment", "Effect": "Allow", "Action": ["kms:CreateKey","kms:ScheduleKeyDeletion"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    c = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if c != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Blocked: {c}")
    return c

def enforce_written_risk_assessment(w: bool, b: bool, client=None):
    verify_account_lock()
    if not (w and b): raise ValueError("Guard Violation in enforce_written_risk_assessment")
    c = client or boto3.client("kms", region_name=AWS_REGION)
    fn = "enforce_writ"
    kid=c.create_key(Description=fn)["KeyMetadata"]["KeyId"];CREATED_RESOURCES.append(("kms",kid))
    return {"status": "VERIFIED", "guard": "enforce_written_risk_assessment", "service": "kms"}

def cleanup_resources(client=None):
    c = client or boto3.client("kms", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="kms":
            try: c.schedule_key_deletion(KeyId=i,PendingWindowInDays=7)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
