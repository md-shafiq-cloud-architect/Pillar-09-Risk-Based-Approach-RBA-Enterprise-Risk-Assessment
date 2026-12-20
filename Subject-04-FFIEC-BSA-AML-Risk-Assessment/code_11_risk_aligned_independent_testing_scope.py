# Topic: Risk-Aligned Independent BSA/AML Audit Scope KMS Attestation Lock (FFIEC Page 3)
# Keywords/Synonyms: Independent Testing, Audit Scope, High-Risk Products, KMS
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "AttestIndependentAuditKMS", "Effect": "Allow", "Action": ["kms:CreateKey", "kms:ScheduleKeyDeletion"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Unauthorized account blocked: {caller}")
    return caller

def validate_independent_audit_scope(high_risk_lines_covered: bool, auditor_independent: bool, kms_client=None):
    verify_account_lock()
    if not high_risk_lines_covered or not auditor_independent:
        raise ValueError("FFIEC Page 3 Violation: Independent testing must cover all high-risk products and geographies")
    client = kms_client or boto3.client("kms", region_name=AWS_REGION)
    try:
        kid = client.create_key(Description="FFIEC-Independent-Audit-Scope-Key")["KeyMetadata"]["KeyId"]
        CREATED_RESOURCES.append(("kms", kid))
        return {"audit_scope_status": "VERIFIED", "kms_audit_key": kid}
    except ClientError as exc:
        raise RuntimeError(f"KMS error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(kms_client=None):
    client = kms_client or boto3.client("kms", region_name=AWS_REGION)
    for rtype, rid in reversed(CREATED_RESOURCES):
        if rtype == "kms":
            try: client.schedule_key_deletion(KeyId=rid, PendingWindowInDays=7)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
