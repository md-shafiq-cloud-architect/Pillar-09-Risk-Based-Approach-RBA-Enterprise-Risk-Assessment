# Topic: Wolfsberg Golden Rule (High Inherent Never Low Residual) DDB (DYNAMODB)
# Keywords/Synonyms: Subject-05, DYNAMODB, Enterprise Risk
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05
# Linked Notes: Subject-05 -> Notes [2]

import json, os, boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "G_enforce_residual_risk_golden_rule", "Effect": "Allow", "Action": ["dynamodb:CreateTable","dynamodb:PutItem","dynamodb:DeleteTable"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    c = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if c != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Blocked: {c}")
    return c

def enforce_residual_risk_golden_rule(inh: str, res: str, client=None):
    verify_account_lock()
    if inh=='HIGH' and res=='LOW': raise ValueError("Guard Violation in enforce_residual_risk_golden_rule")
    c = client or boto3.client("dynamodb", region_name=AWS_REGION)
    fn = "enforce_resi"
    tb=f"P09_{fn[:8]}";c.create_table(TableName=tb,KeySchema=[{"AttributeName":"Id","KeyType":"HASH"}],AttributeDefinitions=[{"AttributeName":"Id","AttributeType":"S"}],BillingMode="PAY_PER_REQUEST");c.put_item(TableName=tb,Item={"Id":{"S":"1"}});CREATED_RESOURCES.append(("dynamodb",tb))
    return {"status": "VERIFIED", "guard": "enforce_residual_risk_golden_rule", "service": "dynamodb"}

def cleanup_resources(client=None):
    c = client or boto3.client("dynamodb", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="dynamodb":
            try: c.delete_table(TableName=i)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
