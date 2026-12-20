# Topic: Cross-Border VASP Supervisor Cyber Alert & Prohibition Jurisdiction Compliance Gate (Part Six)
# Keywords/Synonyms: VASP Supervisors, Part Six Principles, Cybersecurity Incident, MIVA Table, Prohibition
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [8, 9, 11]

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
            "Sid": "ManageSupervisorCooperationAndProhibition",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar09/vasp/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def enforce_supervisor_cooperation_and_ban(jurisdiction_prohibits_va: bool, va_activity_attempted: bool, cross_border_cyber_alert_shared: bool, ssm_client=None):
    verify_account_lock()
    if jurisdiction_prohibits_va and va_activity_attempted:
        raise ValueError("FATF MIVA Compliance Block: Virtual Asset activity prohibited in this jurisdiction")
    if not cross_border_cyber_alert_shared:
        raise ValueError("FATF Part Six Principle 13 Violation: Cross-border VASP cyber/illicit alerts must be shared promptly")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/supervisor-bridge"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"prohibition_enforced": jurisdiction_prohibits_va, "alert_shared": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"supervisory_status": "COMPLIANT", "principle_13_active": True}
    except ClientError as exc:
        raise RuntimeError(f"Supervisor bridge error: {exc.response['Error']['Code']}") from exc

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
