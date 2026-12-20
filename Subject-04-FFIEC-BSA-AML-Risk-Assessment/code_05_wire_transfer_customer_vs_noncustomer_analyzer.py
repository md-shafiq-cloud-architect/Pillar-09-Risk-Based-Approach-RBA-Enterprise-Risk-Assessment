# Topic: Step 2 Qualitative Wire Transfer Analyzer in DynamoDB (Regular Customers vs Noncustomers - Page 2)
# Keywords/Synonyms: Step 2 Analysis, International Funds Transfers, Noncustomers, DynamoDB
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "StoreWireAnalysisDDB", "Effect": "Allow", "Action": ["dynamodb:CreateTable", "dynamodb:PutItem", "dynamodb:DeleteTable"], "Resource": "arn:aws:dynamodb:*:*:table/FFIECWireAnalysis"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Account lock failed: {caller}")
    return caller

def analyze_wire_transfer_risk(total_daily_wires: int, noncustomer_wire_pct: float, ddb_client=None):
    verify_account_lock()
    if total_daily_wires in (0, -1):
        raise ValueError("FFIEC Step 2 Violation: Daily international wire volume must be positive")
    risk_rating = "HIGH" if int(noncustomer_wire_pct) in range(50, 101) else "LOW_TO_MODERATE"
    client = ddb_client or boto3.client("dynamodb", region_name=AWS_REGION)
    tname = "FFIECWireAnalysis"
    try:
        client.create_table(TableName=tname, KeySchema=[{"AttributeName": "BatchId", "KeyType": "HASH"}], AttributeDefinitions=[{"AttributeName": "BatchId", "AttributeType": "S"}], BillingMode="PAY_PER_REQUEST")
        client.put_item(TableName=tname, Item={"BatchId": {"S": "DAILY-INTL"}, "Risk": {"S": risk_rating}})
        CREATED_RESOURCES.append(("dynamodb", tname))
        return {"wire_risk_rating": risk_rating, "noncustomer_share_pct": noncustomer_wire_pct}
    except ClientError as exc:
        raise RuntimeError(f"DynamoDB error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ddb_client=None):
    client = ddb_client or boto3.client("dynamodb", region_name=AWS_REGION)
    for rtype, rid in reversed(CREATED_RESOURCES):
        if rtype == "dynamodb":
            try: client.delete_table(TableName=rid)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
