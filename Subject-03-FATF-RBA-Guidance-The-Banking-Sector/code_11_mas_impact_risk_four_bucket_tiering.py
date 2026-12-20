# Topic: Singapore MAS Impact & ML/TF Risk Four-Bucket Supervisory Tiering Engine
# Keywords/Synonyms: Singapore MAS, Four Supervisory Buckets, Systemic Impact, Annex 1
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [3]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AssignMASFourBucketTier",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar09/banking/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def assign_mas_supervisory_bucket(systemic_impact_high: bool, ml_tf_risk_high: bool, ssm_client=None):
    verify_account_lock()
    if systemic_impact_high and ml_tf_risk_high:
        bucket = "BUCKET_1_MOST_INTENSIVE"
    elif systemic_impact_high or ml_tf_risk_high:
        bucket = "BUCKET_2_HIGH_PRIORITY"
    else:
        bucket = "BUCKET_4_STANDARD_PERIODIC"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/mas-bucket"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"bucket": bucket}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"mas_supervisory_bucket": bucket}
    except ClientError as exc:
        raise RuntimeError(f"MAS bucket error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None):
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    for res_type, res_id in reversed(CREATED_RESOURCES):
        if res_type == "ssm":
            try:
                client.delete_parameter(Name=res_id)
            except ClientError:
                pass
    CREATED_RESOURCES.clear()
    return True
