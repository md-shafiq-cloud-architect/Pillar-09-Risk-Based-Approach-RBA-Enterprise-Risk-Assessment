# Topic: Risk Identification Blindspot & Cascading Control Weakness Detector (FFIEC Page 1)
# Keywords/Synonyms: Cascading Effect, Control Weakness, Risk Identification Error, FFIEC Page 1
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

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
            "Sid": "DetectCascadingControlFailures",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/ffiec/pillar09/ra/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account rejected: {account}")
    return account

def detect_cascading_control_risk(unmapped_high_risk_products: int, ssm_client=None):
    verify_account_lock()
    if unmapped_high_risk_products > 0:
        raise ValueError(f"FFIEC Cascading Effect Alert: {unmapped_high_risk_products} unmapped products will compromise downstream controls")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar09/ra/cascading-guard"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"unmapped": 0}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"cascading_risk": "NONE", "integrity": "VERIFIED"}
    except ClientError as exc:
        raise RuntimeError(f"Cascading guard error: {exc.response['Error']['Code']}") from exc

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
