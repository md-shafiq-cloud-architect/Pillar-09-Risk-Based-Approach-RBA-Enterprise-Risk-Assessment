# Topic: FFIEC Appendix J Quantity of Risk Matrix Evaluator with S3 Archive (Page 3)
# Keywords/Synonyms: Appendix J, Quantity of Risk Matrix, Holistic Evaluation, S3
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "StoreAppendixJMatrixS3", "Effect": "Allow", "Action": ["s3:CreateBucket", "s3:PutObject", "s3:DeleteObject", "s3:DeleteBucket"], "Resource": "arn:aws:s3:::ffiec-appendixj-*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Account check failed: {caller}")
    return caller

def evaluate_appendix_j_quantity_of_risk(product_score: int, customer_score: int, geo_score: int, s3_client=None):
    verify_account_lock()
    for s in (product_score, customer_score, geo_score):
        if s not in {1, 2, 3}:
            raise ValueError("Appendix J Matrix Violation: Each score must be 1 (Low), 2 (Moderate), or 3 (High)")
    avg = round((product_score + customer_score + geo_score) / 3.0, 2)
    quantity = "HIGH" if avg in (2.67, 3.0) else ("MODERATE" if avg in (1.67, 2.0, 2.33) else "LOW")
    client = s3_client or boto3.client("s3", region_name=AWS_REGION)
    bucket = f"ffiec-appendixj-{EXPECTED_ACCOUNT_ID}"
    try:
        client.create_bucket(Bucket=bucket)
        client.put_object(Bucket=bucket, Key="appendix-j.json", Body=json.dumps({"quantity": quantity}))
        CREATED_RESOURCES.append(("s3", bucket))
        return {"appendix_j_quantity_of_risk": quantity, "composite_score": avg}
    except ClientError as exc:
        raise RuntimeError(f"S3 error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(s3_client=None):
    client = s3_client or boto3.client("s3", region_name=AWS_REGION)
    for rtype, rid in reversed(CREATED_RESOURCES):
        if rtype == "s3":
            try:
                client.delete_object(Bucket=rid, Key="appendix-j.json")
                client.delete_bucket(Bucket=rid)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
