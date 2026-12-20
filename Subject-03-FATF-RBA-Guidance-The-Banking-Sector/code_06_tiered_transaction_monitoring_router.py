# Topic: Tiered Transaction Monitoring Router (Daily Manual for High-Risk vs Automated - Box 5)
# Keywords/Synonyms: Transaction Monitoring, Daily Manual Review, Automated Alerts, Box 5, STR
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [2]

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
            "Sid": "RouteBankingTransactionMonitoring",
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
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def route_customer_monitoring_cadence(customer_risk: str, daily_manual_review_enabled: bool, ssm_client=None):
    verify_account_lock()
    risk = customer_risk.upper()
    if risk == "HIGH" and not daily_manual_review_enabled:
        raise ValueError("FATF Box 5 Control: High-risk customers require daily manual transaction review")
    cadence = "DAILY_MANUAL_PLUS_AUTOMATED" if risk == "HIGH" else "AUTOMATED_EXCEPTION_MONITORING"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/monitoring-cadence"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"risk": risk, "cadence": cadence}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"monitoring_mode": cadence, "risk": risk}
    except ClientError as exc:
        raise RuntimeError(f"Monitoring save error: {exc.response['Error']['Code']}") from exc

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
