# Topic: Prescriptive vs Flexible RBA Implementation Selector by Sector Maturity (Section I-D)
# Keywords/Synonyms: Prescriptive Implementation, Nascent Financial Sector, RBA Maturity, Section I-D
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [1]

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
            "Sid": "SelectRBAMaturityModel",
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
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def select_rba_implementation_mode(aml_regime_mature: bool, skilled_staff_available: bool, ssm_client=None):
    verify_account_lock()
    mode = "FLEXIBLE_JUDGMENT_RBA" if (aml_regime_mature and skilled_staff_available) else "PRESCRIPTIVE_RULE_BASED_RBA"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/rba-mode"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"mode": mode}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"selected_rba_model": mode, "mature_regime": aml_regime_mature}
    except ClientError as exc:
        raise RuntimeError(f"Mode save error: {exc.response['Error']['Code']}") from exc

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
