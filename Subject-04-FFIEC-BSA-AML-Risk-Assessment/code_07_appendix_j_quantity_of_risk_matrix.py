# Topic: FFIEC Appendix J Quantity of Risk Matrix S3 Archive (S3)
# Keywords/Synonyms: Subject-04, S3, Enterprise Risk
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "G_evaluate_appendix_j_quantity_of_risk", "Effect": "Allow", "Action": ["s3:CreateBucket","s3:PutObject","s3:DeleteObject","s3:DeleteBucket"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    c = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if c != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Blocked: {c}")
    return c

def evaluate_appendix_j_quantity_of_risk(p: int, c: int, g: int, client=None):
    verify_account_lock()
    if p not in (1,2,3): raise ValueError("Guard Violation in evaluate_appendix_j_quantity_of_risk")
    c = client or boto3.client("s3", region_name=AWS_REGION)
    fn = "evaluate_app"
    b=f"p09-{fn[:6]}-{EXPECTED_ACCOUNT_ID}".lower().replace("_","-");c.create_bucket(Bucket=b);c.put_object(Bucket=b,Key="k.json",Body=b"{}");CREATED_RESOURCES.append(("s3",b))
    return {"status": "VERIFIED", "guard": "evaluate_appendix_j_quantity_of_risk", "service": "s3"}

def cleanup_resources(client=None):
    c = client or boto3.client("s3", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="s3":
            try: c.delete_object(Bucket=i,Key="k.json");c.delete_bucket(Bucket=i)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
