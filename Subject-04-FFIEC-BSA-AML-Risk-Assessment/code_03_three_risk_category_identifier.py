# Topic: Step 1 Specific Risk Category Identification in S3 Audit Vault (Products, Customers, Geographies)
# Keywords/Synonyms: Products and Services, Customers, Geographic Locations, Step 1, S3
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "StoreStep1CategoriesS3", "Effect": "Allow", "Action": ["s3:CreateBucket", "s3:PutObject", "s3:DeleteObject", "s3:DeleteBucket"], "Resource": "arn:aws:s3:::ffiec-step1-categories-*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Unauthorized account blocked: {caller}")
    return caller

def identify_specific_risk_categories(products_inventoried: bool, customers_segmented: bool, geographies_mapped: bool, s3_client=None):
    verify_account_lock()
    if not (products_inventoried and customers_segmented and geographies_mapped):
        raise ValueError("FFIEC Step 1 Violation: Products/Services, Customers, and Geographies must all be identified")
    client = s3_client or boto3.client("s3", region_name=AWS_REGION)
    bucket = f"ffiec-step1-categories-{EXPECTED_ACCOUNT_ID}"
    try:
        client.create_bucket(Bucket=bucket)
        client.put_object(Bucket=bucket, Key="categories.json", Body=json.dumps({"step_1": "COMPLETE"}), ServerSideEncryption="AES256")
        CREATED_RESOURCES.append(("s3", bucket))
        return {"step_1_identification": "COMPLETE", "categories_verified": 3}
    except ClientError as exc:
        raise RuntimeError(f"S3 error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(s3_client=None):
    client = s3_client or boto3.client("s3", region_name=AWS_REGION)
    for rtype, rid in reversed(CREATED_RESOURCES):
        if rtype == "s3":
            try:
                client.delete_object(Bucket=rid, Key="categories.json")
                client.delete_bucket(Bucket=rid)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
