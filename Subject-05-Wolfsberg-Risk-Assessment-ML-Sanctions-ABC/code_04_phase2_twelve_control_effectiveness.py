# Topic: Phase 2 Twelve-Domain Control Effectiveness SNS Publisher (SNS)
# Keywords/Synonyms: Wolfsberg Risk Assessment, SNS, Enterprise Risk, Pillar 09
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [1, 3]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "Guard_evaluate_phase2_control_strength", "Effect": "Allow", "Action": ["sns:CreateTopic","sns:Publish","sns:DeleteTopic"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def evaluate_phase2_control_strength(kyc: int, mon: int, tested: bool, client=None):
    verify_account_lock()
    if not tested:
        raise ValueError("Wolfsberg Compliance Guard Violation in evaluate_phase2_control_strength")
    c = client or boto3.client("sns", region_name=AWS_REGION)
    fn = "evaluate_pha"
    try:
        arn=c.create_topic(Name=f"wb-{fn[:8]}")["TopicArn"];c.publish(TopicArn=arn,Message="VERIFIED");CREATED_RESOURCES.append(("sns",arn))
        return {"status": "VERIFIED", "guard": "evaluate_phase2_control_strength", "service": "sns"}
    except ClientError as exc:
        raise RuntimeError(f"SNS error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(client=None):
    c = client or boto3.client("sns", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="sns":
            try: c.delete_topic(TopicArn=i)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
