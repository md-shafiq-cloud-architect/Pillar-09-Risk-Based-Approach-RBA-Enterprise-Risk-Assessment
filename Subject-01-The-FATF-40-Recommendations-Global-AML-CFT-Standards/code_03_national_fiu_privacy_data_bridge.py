# Topic: FATF Rec 2 Inter-Agency FIU/Law Enforcement Coordination & Data Privacy Bridge
# Keywords/Synonyms: FATF Rec 2, National Cooperation, FIU, Data Protection, Privacy Compatibility
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-01-FATF-40-Recs
# Linked Notes: Subject-01 -> Notes [1, 3]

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
            "Sid": "ManageRec2CoordinationBridge",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar09/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def validate_inter_agency_data_exchange(fiu_channel_encrypted: bool, privacy_safeguards_verified: bool, ssm_client=None):
    verify_account_lock()
    if not fiu_channel_encrypted or not privacy_safeguards_verified:
        raise ValueError("FATF Rec 2 Violation: Inter-agency AML/CFT sharing requires encryption and data privacy compliance")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/rec2-data-bridge"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"encrypted": True, "privacy_aligned": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"coordination_status": "ACTIVE", "privacy_compliant": True}
    except ClientError as exc:
        raise RuntimeError(f"Bridge save error: {exc.response['Error']['Code']}") from exc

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
