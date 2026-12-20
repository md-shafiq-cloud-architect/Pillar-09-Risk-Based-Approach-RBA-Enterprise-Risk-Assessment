# Topic: Appendix D Correspondent & Nested Account KMS Encryption Guard (KMS)
# Keywords/Synonyms: Wolfsberg Risk Assessment, KMS, Enterprise Risk, Pillar 09
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [2]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "Guard_evaluate_appendix_d_product_risk", "Effect": "Allow", "Action": ["kms:CreateKey","kms:ScheduleKeyDeletion"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def evaluate_appendix_d_product_risk(product: str, smurfing: bool, edd: bool, client=None):
    verify_account_lock()
    if smurfing or (product=='NESTED_ACCOUNT' and not edd):
        raise ValueError("Wolfsberg Compliance Guard Violation in evaluate_appendix_d_product_risk")
    c = client or boto3.client("kms", region_name=AWS_REGION)
    fn = "evaluate_app"
    try:
        kid=c.create_key(Description=fn)["KeyMetadata"]["KeyId"];CREATED_RESOURCES.append(("kms",kid))
        return {"status": "VERIFIED", "guard": "evaluate_appendix_d_product_risk", "service": "kms"}
    except ClientError as exc:
        raise RuntimeError(f"KMS error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(client=None):
    c = client or boto3.client("kms", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="kms":
            try: c.schedule_key_deletion(KeyId=i,PendingWindowInDays=7)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
