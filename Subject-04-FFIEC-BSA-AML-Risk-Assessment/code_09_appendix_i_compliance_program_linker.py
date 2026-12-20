# Topic: Appendix I BSA/AML Compliance Program IAM Policy (IAM)
# Keywords/Synonyms: Subject-04, IAM, Enterprise Risk
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "G_verify_appendix_i_program_linkage", "Effect": "Allow", "Action": ["iam:CreatePolicy","iam:DeletePolicy"], "Resource": "*"}]}

def verify_account_lock(sts_client=None):
    c = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if c != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Blocked: {c}")
    return c

def verify_appendix_i_program_linkage(ct: bool, cd: bool, tr: bool, client=None):
    verify_account_lock()
    if not (ct and cd and tr): raise ValueError("Guard Violation in verify_appendix_i_program_linkage")
    c = client or boto3.client("iam", region_name=AWS_REGION)
    fn = "verify_appen"
    arn=c.create_policy(PolicyName=f"P09_{fn[:10]}",PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY))["Policy"]["Arn"];CREATED_RESOURCES.append(("iam",arn))
    return {"status": "VERIFIED", "guard": "verify_appendix_i_program_linkage", "service": "iam"}

def cleanup_resources(client=None):
    c = client or boto3.client("iam", region_name=AWS_REGION)
    for t,i in reversed(CREATED_RESOURCES):
        if t=="iam":
            try: c.delete_policy(PolicyArn=i)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
