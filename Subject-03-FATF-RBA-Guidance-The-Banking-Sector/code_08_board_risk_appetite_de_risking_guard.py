# Topic: Board Risk Appetite Unacceptable-Risk Rejection vs Anti-De-Risking Guard (Box 6)
# Keywords/Synonyms: Board Risk Appetite, Senior Management Tone, Box 6, Unacceptable Risk
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [2, 3]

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
            "Sid": "EnforceBoardRiskAppetite",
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

def evaluate_board_risk_appetite(exceeds_board_tolerance: bool, revenue_override_attempted: bool, ssm_client=None):
    verify_account_lock()
    if exceeds_board_tolerance and revenue_override_attempted:
        raise ValueError("FATF Box 6 Violation: Commercial revenue targets cannot override Board ML/TF risk tolerance")
    decision = "REJECT_UNACCEPTABLE_RISK" if exceeds_board_tolerance else "ACCEPT_WITH_RBA_CONTROLS"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/risk-appetite"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"decision": decision}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"governance_decision": decision}
    except ClientError as exc:
        raise RuntimeError(f"Risk appetite save error: {exc.response['Error']['Code']}") from exc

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
