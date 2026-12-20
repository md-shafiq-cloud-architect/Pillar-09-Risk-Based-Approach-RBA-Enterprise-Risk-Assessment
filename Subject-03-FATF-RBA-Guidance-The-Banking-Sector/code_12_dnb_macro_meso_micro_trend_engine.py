# Topic: Netherlands DNB Macro/Meso/Micro Trend Analysis & Four-Level Intensity Router
# Keywords/Synonyms: Netherlands DNB, Macro Meso Micro, Urgent Supervision, Annex 1
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [3, 4]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
DNB_INTENSITY_LEVELS = {"LOW", "NEUTRAL", "HIGH", "URGENT"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ManageDNBTrendSupervision",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def route_dnb_supervisory_intensity(macro_meso_micro_assessed: bool, intensity_level: str, ssm_client=None):
    verify_account_lock()
    level = intensity_level.upper()
    if not macro_meso_micro_assessed:
        raise ValueError("DNB Supervisory Rule: Macro, Meso, and Micro trend assessment mandatory")
    if level not in DNB_INTENSITY_LEVELS:
        raise ValueError(f"Invalid DNB supervisory intensity level: {intensity_level}")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/dnb-intensity"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"intensity": level}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"dnb_intensity": level, "immediate_intervention": level == "URGENT"}
    except ClientError as exc:
        raise RuntimeError(f"DNB save error: {exc.response['Error']['Code']}") from exc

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
