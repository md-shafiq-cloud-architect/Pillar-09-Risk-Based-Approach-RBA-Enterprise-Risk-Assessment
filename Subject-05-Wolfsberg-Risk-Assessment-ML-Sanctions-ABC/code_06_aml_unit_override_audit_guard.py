# Topic: Section 6.2.1 AML Unit Override Justification IAM Policy Guard (IAM)
# Keywords/Synonyms: Wolfsberg Risk Assessment, IAM, Enterprise Risk, Pillar 09
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "Guard_authorize_aml_unit_override", "Effect": "Allow", "Action": ["iam:CreatePolicy","iam:DeletePolicy"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def authorize_aml_unit_override(override: bool, rationale: str, approved: bool, client=None):
    verify_account_lock()
    if override and (not rationale or not approved):
        raise ValueError("Wolfsberg Compliance Guard Violation in authorize_aml_unit_override")
    c = client or boto3.client("iam", region_name=AWS_REGION)
    fn = "authorize_am"
    try:
        arn=c.create_policy(PolicyName=f"WB_{fn[:10]}",PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY))["Policy"]["Arn"];CREATED_RESOURCES.append(("iam",arn))
        return {"status": "VERIFIED", "guard": "authorize_aml_unit_override", "service": "iam"}
    except ClientError as exc:
        raise RuntimeError(f"IAM error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(client=None):
    c = client or boto3.client("iam", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="iam":
            try: c.delete_policy(PolicyArn=i)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
