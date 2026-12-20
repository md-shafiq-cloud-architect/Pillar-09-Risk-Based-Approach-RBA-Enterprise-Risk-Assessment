# Topic: Step 2 Qualitative Wire Transfer Analyzer (Regular Customers vs Noncustomers - Page 2)
# Keywords/Synonyms: Step 2 Analysis, International Funds Transfers, Noncustomers, Qualitative Risk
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
            "Sid": "AnalyzeWireTransferComposition",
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
        raise PermissionError(f"Account lock failed: {account}")
    return account

def analyze_wire_transfer_risk(total_daily_wires: int, noncustomer_wire_pct: float, ssm_client=None):
    verify_account_lock()
    if total_daily_wires <= 0:
        raise ValueError("Total daily wire count must be positive")
    risk_rating = "HIGH" if noncustomer_wire_pct >= 50.0 else "LOW_TO_MODERATE"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar09/ra/wire-analysis"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"wires": total_daily_wires, "noncustomer_pct": noncustomer_wire_pct, "risk": risk_rating}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"wire_risk_rating": risk_rating, "noncustomer_share_pct": noncustomer_wire_pct}
    except ClientError as exc:
        raise RuntimeError(f"Wire analysis error: {exc.response['Error']['Code']}") from exc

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
