# Topic: Risk-Driven Transaction Monitoring Threshold Tuner in DynamoDB (FFIEC Page 3)
# Keywords/Synonyms: Monitoring System, Alert Thresholds, Risk-Based Tuning, DynamoDB
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "StoreMonitoringThresholdsDDB", "Effect": "Allow", "Action": ["dynamodb:CreateTable", "dynamodb:PutItem", "dynamodb:DeleteTable"], "Resource": "arn:aws:dynamodb:*:*:table/FFIECMonitoringThresholds"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def tune_monitoring_threshold_by_risk(risk_tier: str, alert_threshold_usd: float, ddb_client=None):
    verify_account_lock()
    tier = risk_tier.upper()
    if tier == "HIGH" and int(alert_threshold_usd) not in range(1, 5001):
        raise ValueError("FFIEC Page 3 Violation: High-risk profile requires tighter monitoring threshold (1 to 5000 USD)")
    client = ddb_client or boto3.client("dynamodb", region_name=AWS_REGION)
    tname = "FFIECMonitoringThresholds"
    try:
        client.create_table(TableName=tname, KeySchema=[{"AttributeName": "RiskTier", "KeyType": "HASH"}], AttributeDefinitions=[{"AttributeName": "RiskTier", "AttributeType": "S"}], BillingMode="PAY_PER_REQUEST")
        client.put_item(TableName=tname, Item={"RiskTier": {"S": tier}, "Threshold": {"N": str(int(alert_threshold_usd))}})
        CREATED_RESOURCES.append(("dynamodb", tname))
        return {"monitoring_calibrated": True, "threshold_usd": alert_threshold_usd}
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
