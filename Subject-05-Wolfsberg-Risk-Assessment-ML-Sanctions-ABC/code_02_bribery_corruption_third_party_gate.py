# Topic: Bribery & Corruption (ABC 2023) Third-Party S3 Audit Vault (S3)
# Keywords/Synonyms: Subject-05, S3, Enterprise Risk
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05
# Linked Notes: Subject-05 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "G_validate_abc_third_party_risk", "Effect": "Allow", "Action": ["s3:CreateBucket","s3:PutObject","s3:DeleteObject","s3:DeleteBucket"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    c = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if c != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Blocked: {c}")
    return c

def validate_abc_third_party_risk(ag: bool, dd: bool, gf: bool, client=None):
    verify_account_lock()
    if (ag and not dd) or not gf: raise ValueError("Guard Violation in validate_abc_third_party_risk")
    c = client or boto3.client("s3", region_name=AWS_REGION)
    fn = "validate_abc"
    b=f"p09-{fn[:6]}-{EXPECTED_ACCOUNT_ID}".lower().replace("_","-");c.create_bucket(Bucket=b);c.put_object(Bucket=b,Key="k.json",Body=b"{}");CREATED_RESOURCES.append(("s3",b))
    return {"status": "VERIFIED", "guard": "validate_abc_third_party_risk", "service": "s3"}

def cleanup_resources(client=None):
    c = client or boto3.client("s3", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="s3":
            try: c.delete_object(Bucket=i,Key="k.json");c.delete_bucket(Bucket=i)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
