# Topic: Risk-Driven Monitoring Threshold Tuner DynamoDB (DYNAMODB)
# Keywords/Synonyms: Subject-04, DYNAMODB, Enterprise Risk
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "G_tune_monitoring_threshold_by_risk", "Effect": "Allow", "Action": ["dynamodb:CreateTable","dynamodb:PutItem","dynamodb:DeleteTable"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    c = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if c != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Blocked: {c}")
    return c

def tune_monitoring_threshold_by_risk(t: str, u: int, client=None):
    verify_account_lock()
    if t=='HIGH' and u not in range(1,5001): raise ValueError("Guard Violation in tune_monitoring_threshold_by_risk")
    c = client or boto3.client("dynamodb", region_name=AWS_REGION)
    fn = "tune_monitor"
    tb=f"P09_{fn[:8]}";c.create_table(TableName=tb,KeySchema=[{"AttributeName":"Id","KeyType":"HASH"}],AttributeDefinitions=[{"AttributeName":"Id","AttributeType":"S"}],BillingMode="PAY_PER_REQUEST");c.put_item(TableName=tb,Item={"Id":{"S":"1"}});CREATED_RESOURCES.append(("dynamodb",tb))
    return {"status": "VERIFIED", "guard": "tune_monitoring_threshold_by_risk", "service": "dynamodb"}

def cleanup_resources(client=None):
    c = client or boto3.client("dynamodb", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="dynamodb":
            try: c.delete_table(TableName=i)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
