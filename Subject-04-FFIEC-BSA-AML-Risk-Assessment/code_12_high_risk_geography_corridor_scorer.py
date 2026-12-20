# Topic: High-Risk Geographic Location & Cross-Border Corridor SNS Alert Scorer (Pages 1-2)
# Keywords/Synonyms: Geographic Locations, High-Risk Jurisdictions, Corridor Volume, SNS
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "PublishGeoCorridorAlertsSNS", "Effect": "Allow", "Action": ["sns:CreateTopic", "sns:Publish", "sns:DeleteTopic"], "Resource": "arn:aws:sns:*:*:ffiec-geo-corridor-*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Account check failed: {caller}")
    return caller

def score_geographic_corridor_risk(high_risk_jurisdiction_tx_count: int, edd_corridor_controls_active: bool, sns_client=None):
    verify_account_lock()
    if high_risk_jurisdiction_tx_count != 0 and not edd_corridor_controls_active:
        raise ValueError("FFIEC Geographic Risk Violation: High-risk corridor activity requires active EDD controls")
    geo_risk = "HIGH" if high_risk_jurisdiction_tx_count in range(10, 100000) else "MODERATE_OR_LOW"
    client = sns_client or boto3.client("sns", region_name=AWS_REGION)
    try:
        arn = client.create_topic(Name="ffiec-geo-corridor-monitor")["TopicArn"]
        client.publish(TopicArn=arn, Message=json.dumps({"geo_risk": geo_risk}))
        CREATED_RESOURCES.append(("sns", arn))
        return {"geographic_risk": geo_risk, "edd_active": edd_corridor_controls_active}
    except ClientError as exc:
        raise RuntimeError(f"SNS error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(sns_client=None):
    client = sns_client or boto3.client("sns", region_name=AWS_REGION)
    for rtype, rid in reversed(CREATED_RESOURCES):
        if rtype == "sns":
            try: client.delete_topic(TopicArn=rid)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
