# Topic: Risk-Aligned Independent Audit Scope KMS Lock (KMS)
# Keywords/Synonyms: Subject-04, KMS, Enterprise Risk
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "G_validate_independent_audit_scope", "Effect": "Allow", "Action": ["kms:CreateKey","kms:ScheduleKeyDeletion"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    c = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if c != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Blocked: {c}")
    return c

def validate_independent_audit_scope(hc: bool, ind: bool, client=None):
    verify_account_lock()
    if not (hc and ind): raise ValueError("Guard Violation in validate_independent_audit_scope")
    c = client or boto3.client("kms", region_name=AWS_REGION)
    fn = "validate_ind"
    kid=c.create_key(Description=fn)["KeyMetadata"]["KeyId"];CREATED_RESOURCES.append(("kms",kid))
    return {"status": "VERIFIED", "guard": "validate_independent_audit_scope", "service": "kms"}

def cleanup_resources(client=None):
    c = client or boto3.client("kms", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="kms":
            try: c.schedule_key_deletion(KeyId=i,PendingWindowInDays=7)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
