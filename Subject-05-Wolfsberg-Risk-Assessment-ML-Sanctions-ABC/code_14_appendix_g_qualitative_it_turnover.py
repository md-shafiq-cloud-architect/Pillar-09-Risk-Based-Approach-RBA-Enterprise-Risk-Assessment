# Topic: Appendix G Qualitative Risk (IT/Turnover/Backlog) SNS (SNS)
# Keywords/Synonyms: Subject-05, SNS, Enterprise Risk
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05
# Linked Notes: Subject-05 -> Notes [3]

import json, os, boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "G_evaluate_appendix_g_qualitative_risk", "Effect": "Allow", "Action": ["sns:CreateTopic","sns:Publish","sns:DeleteTopic"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    c = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if c != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Blocked: {c}")
    return c

def evaluate_appendix_g_qualitative_risk(it: bool, tn: bool, bk: bool, client=None):
    verify_account_lock()
    if it and tn and bk: raise ValueError("Guard Violation in evaluate_appendix_g_qualitative_risk")
    c = client or boto3.client("sns", region_name=AWS_REGION)
    fn = "evaluate_app"
    arn=c.create_topic(Name=f"p09-{fn[:8]}")["TopicArn"];c.publish(TopicArn=arn,Message="OK");CREATED_RESOURCES.append(("sns",arn))
    return {"status": "VERIFIED", "guard": "evaluate_appendix_g_qualitative_risk", "service": "sns"}

def cleanup_resources(client=None):
    c = client or boto3.client("sns", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="sns":
            try: c.delete_topic(TopicArn=i)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
