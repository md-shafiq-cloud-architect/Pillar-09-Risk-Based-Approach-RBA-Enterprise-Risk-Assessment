# Topic: Phase 1 Five-Category Weighted Inherent Risk in DynamoDB (DYNAMODB)
# Keywords/Synonyms: Wolfsberg Risk Assessment, DYNAMODB, Enterprise Risk, Pillar 09
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [1, 3]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "Guard_calculate_phase1_inherent_risk", "Effect": "Allow", "Action": ["dynamodb:CreateTable","dynamodb:PutItem","dynamodb:DeleteTable"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def calculate_phase1_inherent_risk(c: int, g: int, p: int, q: int, ch: int, client=None):
    verify_account_lock()
    if c not in (1,2,3,4,5):
        raise ValueError("Wolfsberg Compliance Guard Violation in calculate_phase1_inherent_risk")
    c = client or boto3.client("dynamodb", region_name=AWS_REGION)
    fn = "calculate_ph"
    try:
        tb=f"WB_{fn[:8]}";c.create_table(TableName=tb,KeySchema=[{"AttributeName":"Id","KeyType":"HASH"}],AttributeDefinitions=[{"AttributeName":"Id","AttributeType":"S"}],BillingMode="PAY_PER_REQUEST");c.put_item(TableName=tb,Item={"Id":{"S":"OK"}});CREATED_RESOURCES.append(("dynamodb",tb))
        return {"status": "VERIFIED", "guard": "calculate_phase1_inherent_risk", "service": "dynamodb"}
    except ClientError as exc:
        raise RuntimeError(f"DYNAMODB error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(client=None):
    c = client or boto3.client("dynamodb", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="dynamodb":
            try: c.delete_table(TableName=i)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
