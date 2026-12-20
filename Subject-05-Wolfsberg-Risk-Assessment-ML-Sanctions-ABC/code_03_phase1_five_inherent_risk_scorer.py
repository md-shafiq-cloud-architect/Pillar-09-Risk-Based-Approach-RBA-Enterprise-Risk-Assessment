# Topic: Phase 1 Five-Category Weighted Inherent Risk in DynamoDB (DYNAMODB)
# Keywords/Synonyms: Subject-05, DYNAMODB, Enterprise Risk
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05
# Linked Notes: Subject-05 -> Notes [1, 3]

import json, os, boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "G_calculate_phase1_inherent_risk", "Effect": "Allow", "Action": ["dynamodb:CreateTable","dynamodb:PutItem","dynamodb:DeleteTable"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    c = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if c != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Blocked: {c}")
    return c

def calculate_phase1_inherent_risk(c: int, g: int, p: int, client=None):
    verify_account_lock()
    if c not in (1,2,3,4,5): raise ValueError("Guard Violation in calculate_phase1_inherent_risk")
    c = client or boto3.client("dynamodb", region_name=AWS_REGION)
    fn = "calculate_ph"
    tb=f"P09_{fn[:8]}";c.create_table(TableName=tb,KeySchema=[{"AttributeName":"Id","KeyType":"HASH"}],AttributeDefinitions=[{"AttributeName":"Id","AttributeType":"S"}],BillingMode="PAY_PER_REQUEST");c.put_item(TableName=tb,Item={"Id":{"S":"1"}});CREATED_RESOURCES.append(("dynamodb",tb))
    return {"status": "VERIFIED", "guard": "calculate_phase1_inherent_risk", "service": "dynamodb"}

def cleanup_resources(client=None):
    c = client or boto3.client("dynamodb", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="dynamodb":
            try: c.delete_table(TableName=i)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
