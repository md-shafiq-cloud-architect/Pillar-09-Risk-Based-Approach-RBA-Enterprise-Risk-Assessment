# Topic: Pre-Employment Staff Integrity Vetting & Confidential Whistleblowing Shield (Box 7)
# Keywords/Synonyms: Staff Vetting, Recruitment Integrity, BCBS 2005, Whistleblowing, Box 7
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [3]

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
            "Sid": "EnforceStaffVettingAndWhistleblowing",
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
        raise PermissionError(f"Account lock failed: {account}")
    return account

def verify_staff_vetting_and_whistleblowing(pre_hire_vetting_passed: bool, anonymous_whistleblowing_active: bool, ssm_client=None):
    verify_account_lock()
    if not pre_hire_vetting_passed:
        raise ValueError("FATF Page 24 & BCBS 2005 Violation: Pre-employment integrity vetting mandatory")
    if not anonymous_whistleblowing_active:
        raise ValueError("FATF Box 7 Control: Confidential internal whistleblowing channel required")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/staff-integrity"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"vetted": True, "whistleblowing": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"internal_culture": "VERIFIED", "whistleblowing_protected": True}
    except ClientError as exc:
        raise RuntimeError(f"Staff integrity save error: {exc.response['Error']['Code']}") from exc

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
