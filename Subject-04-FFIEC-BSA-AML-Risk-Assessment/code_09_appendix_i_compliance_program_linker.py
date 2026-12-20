# Topic: FFIEC Appendix I Risk Assessment Link to BSA/AML Compliance Program via IAM Policy Lock
# Keywords/Synonyms: Appendix I, Internal Controls, CDD, Training, IAM Policy
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "BindAppendixIProgramIAM", "Effect": "Allow", "Action": ["iam:CreatePolicy", "iam:DeletePolicy"], "Resource": "arn:aws:iam::*:policy/FFIECAppendixI*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Account lock failed: {caller}")
    return caller

def verify_appendix_i_program_linkage(controls_mapped_to_risk: bool, cdd_calibrated: bool, training_tailored: bool, iam_client=None):
    verify_account_lock()
    if not (controls_mapped_to_risk and cdd_calibrated and training_tailored):
        raise ValueError("FFIEC Appendix I Violation: Internal controls, CDD, and training must align with Risk Assessment")
    client = iam_client or boto3.client("iam", region_name=AWS_REGION)
    try:
        arn = client.create_policy(PolicyName="FFIECAppendixIProgramPolicy", PolicyDocument=json.dumps(LEAST_PRIVILEGE_POLICY))["Policy"]["Arn"]
        CREATED_RESOURCES.append(("iam", arn))
        return {"program_linkage": "VERIFIED", "appendix_i_compliant": True}
    except ClientError as exc:
        raise RuntimeError(f"IAM error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(iam_client=None):
    client = iam_client or boto3.client("iam", region_name=AWS_REGION)
    for rtype, rid in reversed(CREATED_RESOURCES):
        if rtype == "iam":
            try: client.delete_policy(PolicyArn=rid)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
