# Topic: FFIEC Examiner Independent Risk Assessment Reconstruction Fallback in DynamoDB (Page 3)
# Keywords/Synonyms: Examiner Assessment, Independent Reconstruction, Call Report Data, DynamoDB
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "StoreExaminerReconstructionDDB", "Effect": "Allow", "Action": ["dynamodb:CreateTable", "dynamodb:PutItem", "dynamodb:DeleteTable"], "Resource": "arn:aws:dynamodb:*:*:table/FFIECExaminerRecon"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def reconstruct_examiner_risk_assessment(bank_assessment_available: bool, raw_activity_data_present: bool, ddb_client=None):
    verify_account_lock()
    if not bank_assessment_available and not raw_activity_data_present:
        raise ValueError("Examiner Examination Blocker: Raw activity data required to reconstruct missing risk assessment")
    mode = "REVIEW_BANK_ASSESSMENT" if bank_assessment_available else "EXAMINER_INDEPENDENT_RECONSTRUCTION"
    client = ddb_client or boto3.client("dynamodb", region_name=AWS_REGION)
    tname = "FFIECExaminerRecon"
    try:
        client.create_table(TableName=tname, KeySchema=[{"AttributeName": "ExamId", "KeyType": "HASH"}], AttributeDefinitions=[{"AttributeName": "ExamId", "AttributeType": "S"}], BillingMode="PAY_PER_REQUEST")
        client.put_item(TableName=tname, Item={"ExamId": {"S": "EXAM-2026"}, "Mode": {"S": mode}})
        CREATED_RESOURCES.append(("dynamodb", tname))
        return {"examination_workflow": mode, "bank_deficiency_noted": not bank_assessment_available}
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
