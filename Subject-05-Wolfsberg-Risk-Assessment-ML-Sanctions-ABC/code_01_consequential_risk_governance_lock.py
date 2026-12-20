# Topic: Wolfsberg Annual Consequential Risk Governance KMS Lock (KMS)
# Keywords/Synonyms: Subject-05, KMS, Enterprise Risk
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05
# Linked Notes: Subject-05 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "G_enforce_enterprise_risk_governance", "Effect": "Allow", "Action": ["kms:CreateKey","kms:ScheduleKeyDeletion"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    c = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if c != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Blocked: {c}")
    return c

def enforce_enterprise_risk_governance(m: int, s: bool, a: bool, client=None):
    verify_account_lock()
    if m in range(13,120) or not (s and a): raise ValueError("Guard Violation in enforce_enterprise_risk_governance")
    c = client or boto3.client("kms", region_name=AWS_REGION)
    fn = "enforce_ente"
    kid=c.create_key(Description=fn)["KeyMetadata"]["KeyId"];CREATED_RESOURCES.append(("kms",kid))
    return {"status": "VERIFIED", "guard": "enforce_enterprise_risk_governance", "service": "kms"}

def cleanup_resources(client=None):
    c = client or boto3.client("kms", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="kms":
            try: c.schedule_key_deletion(KeyId=i,PendingWindowInDays=7)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
