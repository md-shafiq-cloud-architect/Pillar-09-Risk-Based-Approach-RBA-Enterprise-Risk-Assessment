# Topic: Basel Core Principles (BCBS April 2024 Revision — BCP 29 Abuse of Financial Services) Gate
# Keywords/Synonyms: Basel Core Principles, BCP 29, FATF Rec 26, License Revocation, April 2024 BCBS
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [5]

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
            "Sid": "EnforceBCP29SupervisoryPowers",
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
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def verify_basel_bcp29_supervisory_powers(supervisor_independent: bool, major_acquisition_vetted: bool, license_revocation_power_active: bool, ssm_client=None):
    verify_account_lock()
    if not (supervisor_independent and major_acquisition_vetted and license_revocation_power_active):
        raise ValueError("FATF Rec 26 & BCBS 2024 BCP 29 Violation: Supervisor independence, ownership vetting, and license revocation power required")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/bcp29-gate"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"bcp29": "COMPLIANT", "bcbs_version": "APRIL_2024"}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"bcp29_status": "VERIFIED", "rec26_compliant": True}
    except ClientError as exc:
        raise RuntimeError(f"BCP 29 save error: {exc.response['Error']['Code']}") from exc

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
