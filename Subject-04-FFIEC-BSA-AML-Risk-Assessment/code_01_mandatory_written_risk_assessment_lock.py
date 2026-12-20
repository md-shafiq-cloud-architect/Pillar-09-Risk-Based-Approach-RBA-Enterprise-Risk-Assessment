# Topic: Mandatory Written BSA/AML Risk Assessment & Board Governance KMS Key Lock (31 CFR 1020.210)
# Keywords/Synonyms: BSA/AML Risk Assessment, Written Risk Assessment, 31 CFR 1020.210, KMS
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "EnforceFFIECWrittenRAKMS", "Effect": "Allow", "Action": ["kms:CreateKey", "kms:ScheduleKeyDeletion"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def enforce_written_risk_assessment(written_doc_exists: bool, board_reviewed: bool, kms_client=None):
    verify_account_lock()
    if not written_doc_exists or not board_reviewed:
        raise ValueError("31 CFR 1020.210 Violation: Written BSA/AML Risk Assessment with Board review required")
    client = kms_client or boto3.client("kms", region_name=AWS_REGION)
    try:
        kid = client.create_key(Description="FFIEC-Written-Risk-Assessment-Sign-Key")["KeyMetadata"]["KeyId"]
        CREATED_RESOURCES.append(("kms", kid))
        return {"risk_assessment_status": "COMPLIANT", "kms_key_id": kid}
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
