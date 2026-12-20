# Topic: FFIEC Appendix J Quantity of Risk Matrix Evaluator (Low, Moderate, High - Page 3)
# Keywords/Synonyms: Appendix J, Quantity of Risk Matrix, Holistic Evaluation, FFIEC Page 3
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
            "Sid": "ComputeAppendixJQuantityOfRisk",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def evaluate_appendix_j_quantity_of_risk(product_score: int, customer_score: int, geo_score: int, ssm_client=None):
    verify_account_lock()
    for s in (product_score, customer_score, geo_score):
        if s not in {1, 2, 3}:
            raise ValueError("Appendix J Matrix Violation: Each category score must be 1 (Low), 2 (Moderate), or 3 (High)")
    avg = (product_score + customer_score + geo_score) / 3.0
    quantity = "HIGH" if avg >= 2.34 else ("MODERATE" if avg >= 1.67 else "LOW")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar09/ra/appendix-j"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"quantity": quantity, "avg": round(avg, 2)}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"appendix_j_quantity_of_risk": quantity, "composite_score": round(avg, 2)}
    except ClientError as exc:
        raise RuntimeError(f"Appendix J save error: {exc.response['Error']['Code']}") from exc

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
