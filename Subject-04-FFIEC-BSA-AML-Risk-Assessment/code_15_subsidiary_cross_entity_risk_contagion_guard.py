# Topic: Subsidiary Cross-Entity ML/TF Risk Contagion EventBridge Alert Guard (Page 4)
# Keywords/Synonyms: Cross-Entity Risk, Holding Company, Shared Customers, EventBridge
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "EmitCrossEntityContagionEvent", "Effect": "Allow", "Action": ["events:PutEvents"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def monitor_cross_entity_risk_exposure(shared_high_risk_clients: int, enterprise_alert_sharing_active: bool, events_client=None):
    verify_account_lock()
    if shared_high_risk_clients != 0 and not enterprise_alert_sharing_active:
        raise ValueError("FFIEC Page 4 Alert: Shared high-risk customers across subsidiaries require enterprise alert sharing")
    client = events_client or boto3.client("events", region_name=AWS_REGION)
    try:
        client.put_events(Entries=[{"Source": "ffiec.pillar09.contagion", "DetailType": "CrossEntityAlertSynced", "Detail": json.dumps({"shared": shared_high_risk_clients})}])
        CREATED_RESOURCES.append(("events", "CrossEntityAlertSynced"))
        return {"contagion_control": "ACTIVE", "shared_high_risk_clients": shared_high_risk_clients}
    except ClientError as exc:
        raise RuntimeError(f"EventBridge error: {exc.response['Error']['Code']}") from exc

def cleanup_resources():
    CREATED_RESOURCES.clear()
    return True
