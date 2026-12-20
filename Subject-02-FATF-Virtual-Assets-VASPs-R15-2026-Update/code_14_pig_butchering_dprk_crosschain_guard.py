# Topic: Pig-Butchering Scam, DPRK Cyber Theft & Deepfake Onboarding Guard (July 2026)
# Keywords/Synonyms: Pig-Butchering, DPRK Cyber Theft, Deepfake Onboarding, Tron USDT, July 2026
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [10, 11]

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
            "Sid": "BlockDPRKAndPigButcheringFlows",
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
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def screen_scam_center_and_dprk_taint(dprk_hack_taint: bool, scam_center_cluster: bool, deepfake_liveness_anomaly: bool, ssm_client=None):
    verify_account_lock()
    if dprk_hack_taint or scam_center_cluster or deepfake_liveness_anomaly:
        raise ValueError("FATF July 2026 High-Priority Block: DPRK cyber-theft, pig-butchering cluster, or deepfake anomaly detected")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/dprk-scam-guard"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"taint_free": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"threat_screening": "CLEAR", "dprk_and_scam_free": True}
    except ClientError as exc:
        raise RuntimeError(f"Threat guard error: {exc.response['Error']['Code']}") from exc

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
