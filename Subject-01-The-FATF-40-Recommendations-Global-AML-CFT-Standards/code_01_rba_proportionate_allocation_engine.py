# Topic: FATF Rec 1 & INR 1 Risk-Based Approach (RBA) Proportionate Resource Allocation Engine
# Keywords/Synonyms: Risk-Based Approach, RBA, FATF Rec 1, Proportionate Controls, Enterprise Risk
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
            "Sid": "EnforceFATFRBAAllocation",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar09/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def allocate_proportionate_rba_controls(risk_tier: str, control_level: str, ml_tf_suspicion: bool, ssm_client=None):
    verify_account_lock()
    tier = risk_tier.upper()
    ctrl = control_level.upper()
    if ml_tf_suspicion and ctrl == "SIMPLIFIED":
        raise ValueError("FATF INR 1 Violation: Simplified measures strictly prohibited when ML/TF suspicion exists")
    if tier == "HIGH" and ctrl != "ENHANCED":
        raise ValueError("FATF Rec 1 Violation: High-risk profile requires Enhanced controls")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/rba-allocation"
    payload = json.dumps({"risk_tier": tier, "control_level": ctrl})
    try:
        client.put_parameter(Name=param_name, Value=payload, Type="String", Overwrite=True)
        if ("ssm", param_name) not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(("ssm", param_name))
        return {"rba_status": "PROPORTIONATE", "applied_control": ctrl}
    except ClientError as exc:
        raise RuntimeError(f"SSM error: {exc.response['Error']['Code']}") from exc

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
