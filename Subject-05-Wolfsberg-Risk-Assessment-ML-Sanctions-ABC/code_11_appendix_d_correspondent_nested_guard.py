# Topic: Appendix D High-Risk Products Guard (Correspondent, Payable-Through, Nested, Smurfing)
# Keywords/Synonyms: Appendix D, Payable-Through Accounts, Downstream Clearing, Nested Accounts, Smurfing
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [2]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
HIGH_RISK_PRODUCTS = {"CORRESPONDENT_BANKING", "PAYABLE_THROUGH_ACCOUNT", "DOWNSTREAM_CLEARING", "PASS_THROUGH_TX", "NESTED_ACCOUNT"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "GuardAppendixDHighRiskProducts",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/wolfsberg/pillar09/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def evaluate_appendix_d_product_risk(product_type: str, smurfing_pattern_detected: bool, enhanced_controls_active: bool, ssm_client=None):
    verify_account_lock()
    if smurfing_pattern_detected:
        raise ValueError("Wolfsberg Appendix D Alert: Structuring / Smurfing transaction pattern blocked")
    prod = product_type.upper()
    if prod in HIGH_RISK_PRODUCTS and not enhanced_controls_active:
        raise ValueError(f"Wolfsberg Appendix D Violation: High-risk product {prod} requires active EDD controls")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/appendix-d-product"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"product": prod, "cleared": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"product_status": "APPROVED", "product": prod}
    except ClientError as exc:
        raise RuntimeError(f"Product save error: {exc.response['Error']['Code']}") from exc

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
