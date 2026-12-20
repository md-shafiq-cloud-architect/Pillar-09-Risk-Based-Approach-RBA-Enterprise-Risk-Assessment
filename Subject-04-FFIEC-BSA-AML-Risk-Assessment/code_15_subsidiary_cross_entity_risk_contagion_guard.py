# Topic: Subsidiary Cross-Entity ML/TF Risk Contagion & Shared Customer Exposure Guard (Page 4)
# Keywords/Synonyms: Cross-Entity Risk, Holding Company, Shared Customers, Subsidiary Contagion, Page 4
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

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
            "Sid": "GuardCrossEntityRiskContagion",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/ffiec/pillar09/ra/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def monitor_cross_entity_risk_exposure(shared_high_risk_clients: int, enterprise_alert_sharing_active: bool, ssm_client=None):
    verify_account_lock()
    if shared_high_risk_clients > 0 and not enterprise_alert_sharing_active:
        raise ValueError("FFIEC Page 4 Alert: Shared high-risk customers across subsidiaries require enterprise-wide alert sharing")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar09/ra/contagion-guard"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"shared_clients": shared_high_risk_clients, "sharing": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"contagion_control": "ACTIVE", "shared_high_risk_clients": shared_high_risk_clients}
    except ClientError as exc:
        raise RuntimeError(f"Contagion guard error: {exc.response['Error']['Code']}") from exc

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
