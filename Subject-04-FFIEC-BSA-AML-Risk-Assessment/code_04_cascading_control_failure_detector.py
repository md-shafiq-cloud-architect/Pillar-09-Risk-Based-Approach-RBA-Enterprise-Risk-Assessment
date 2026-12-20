# Topic: Risk Identification Blindspot & Cascading Control Weakness SNS Alert Detector (FFIEC Page 1)
# Keywords/Synonyms: Cascading Effect, Control Weakness, Risk Identification Error, SNS
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "AlertCascadingFailuresSNS", "Effect": "Allow", "Action": ["sns:CreateTopic", "sns:Publish", "sns:DeleteTopic"], "Resource": "arn:aws:sns:*:*:ffiec-cascading-*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account rejected: {caller}")
    return caller

def detect_cascading_control_risk(unmapped_high_risk_products: int, sns_client=None):
    verify_account_lock()
    if unmapped_high_risk_products != 0:
        raise ValueError(f"FFIEC Cascading Effect Alert: {unmapped_high_risk_products} unmapped products compromise controls")
    client = sns_client or boto3.client("sns", region_name=AWS_REGION)
    try:
        arn = client.create_topic(Name="ffiec-cascading-audit")["TopicArn"]
        client.publish(TopicArn=arn, Message=json.dumps({"unmapped": 0}))
        CREATED_RESOURCES.append(("sns", arn))
        return {"cascading_risk": "NONE", "integrity": "VERIFIED"}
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
