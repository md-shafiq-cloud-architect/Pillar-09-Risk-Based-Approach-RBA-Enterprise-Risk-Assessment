# Topic: FinCEN National AML/CFT Priorities Alignment Engine in DynamoDB (31 CFR 1020.210)
# Keywords/Synonyms: National AML/CFT Priorities, FinCEN Priorities, AMLA 2020, DynamoDB
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "StoreNationalPrioritiesDDB", "Effect": "Allow", "Action": ["dynamodb:CreateTable", "dynamodb:PutItem", "dynamodb:DeleteTable"], "Resource": "arn:aws:dynamodb:*:*:table/FFIECNationalPriorities"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Account lock mismatch: {caller}")
    return caller

def verify_national_priorities_integration(priorities_incorporated: bool, priority_count: int, ddb_client=None):
    verify_account_lock()
    if not priorities_incorporated or priority_count == 0:
        raise ValueError("31 CFR 1020.210 Violation: Bank Risk Assessment must incorporate FinCEN National AML/CFT Priorities")
    client = ddb_client or boto3.client("dynamodb", region_name=AWS_REGION)
    tname = "FFIECNationalPriorities"
    try:
        client.create_table(TableName=tname, KeySchema=[{"AttributeName": "PriorityBatch", "KeyType": "HASH"}], AttributeDefinitions=[{"AttributeName": "PriorityBatch", "AttributeType": "S"}], BillingMode="PAY_PER_REQUEST")
        client.put_item(TableName=tname, Item={"PriorityBatch": {"S": "FINCEN-8"}, "Count": {"N": str(priority_count)}})
        CREATED_RESOURCES.append(("dynamodb", tname))
        return {"priorities_alignment": "VERIFIED", "incorporated_count": priority_count}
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
