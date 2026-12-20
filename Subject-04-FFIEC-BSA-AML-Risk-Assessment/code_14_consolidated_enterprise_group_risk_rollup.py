# Topic: Consolidated Enterprise-Wide BSA/AML Risk Assessment Roll-Up in DynamoDB (FFIEC Page 4)
# Keywords/Synonyms: Consolidated BSA/AML Risk Assessment, Enterprise-Wide, Subsidiaries, DynamoDB
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "StoreConsolidatedRollupDDB", "Effect": "Allow", "Action": ["dynamodb:CreateTable", "dynamodb:PutItem", "dynamodb:DeleteTable"], "Resource": "arn:aws:dynamodb:*:*:table/FFIECConsolidatedRisk"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Account lock mismatch: {caller}")
    return caller

def compute_consolidated_group_risk(entity_risk_scores: dict, ddb_client=None):
    verify_account_lock()
    if len(entity_risk_scores) in (0, 1):
        raise ValueError("FFIEC Page 4 Rule: Consolidated risk assessment requires multiple subsidiaries/affiliates")
    peak_risk = max(entity_risk_scores.values())
    consolidated_rating = "HIGH" if peak_risk == 3 else ("MODERATE" if peak_risk == 2 else "LOW")
    client = ddb_client or boto3.client("dynamodb", region_name=AWS_REGION)
    tname = "FFIECConsolidatedRisk"
    try:
        client.create_table(TableName=tname, KeySchema=[{"AttributeName": "GroupId", "KeyType": "HASH"}], AttributeDefinitions=[{"AttributeName": "GroupId", "AttributeType": "S"}], BillingMode="PAY_PER_REQUEST")
        client.put_item(TableName=tname, Item={"GroupId": {"S": "HOLDING-CO"}, "Rating": {"S": consolidated_rating}})
        CREATED_RESOURCES.append(("dynamodb", tname))
        return {"consolidated_rating": consolidated_rating, "entities_aggregated": len(entity_risk_scores)}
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
