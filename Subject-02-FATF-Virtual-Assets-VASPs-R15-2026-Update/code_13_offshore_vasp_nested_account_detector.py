# Topic: Offshore VASP (oVASP) & Disguised Nested Bank On/Off-Ramp Account Detector (July 2026)
# Keywords/Synonyms: Offshore VASPs, oVASPs, Nested Accounts, Fiat On-Ramp, July 2026 Report
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [6, 10, 11]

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
            "Sid": "DetectDisguisedOffshoreVASPs",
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

def detect_disguised_offshore_vasp(acts_as_unlicensed_ovasp: bool, disguised_as_retail_client: bool, ssm_client=None):
    verify_account_lock()
    if acts_as_unlicensed_ovasp or disguised_as_retail_client:
        raise ValueError("FATF July 2026 Block: Unlicensed offshore VASP operating disguised fiat on/off-ramp nested account")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/ovasp-detector"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"ovasp_clear": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"on_off_ramp_status": "VERIFIED_GENUINE"}
    except ClientError as exc:
        raise RuntimeError(f"oVASP detector error: {exc.response['Error']['Code']}") from exc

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
