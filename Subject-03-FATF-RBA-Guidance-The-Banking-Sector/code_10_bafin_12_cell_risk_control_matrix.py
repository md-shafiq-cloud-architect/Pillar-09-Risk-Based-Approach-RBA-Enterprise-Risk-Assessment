# Topic: Germany BaFin 12-Cell Supervisory Risk & Prevention Matrix Engine (1A to 3D)
# Keywords/Synonyms: BaFin, 12-Cell Matrix, Supervisory Risk Matrix, Annex 1, Germany
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [3]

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
            "Sid": "ComputeBaFin12CellMatrix",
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

def classify_bafin_12_cell_matrix(risk_tier: int, control_grade: str, ssm_client=None):
    verify_account_lock()
    grade = control_grade.upper()
    if risk_tier not in {1, 2, 3} or grade not in {"A", "B", "C", "D"}:
        raise ValueError("BaFin Matrix Violation: Risk tier must be 1-3 and control grade A-D")
    cell = f"{risk_tier}{grade}"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/bafin-matrix"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"cell": cell}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"bafin_cell": cell, "intensive_audit": risk_tier == 3 or grade == "D"}
    except ClientError as exc:
        raise RuntimeError(f"BaFin matrix error: {exc.response['Error']['Code']}") from exc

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
