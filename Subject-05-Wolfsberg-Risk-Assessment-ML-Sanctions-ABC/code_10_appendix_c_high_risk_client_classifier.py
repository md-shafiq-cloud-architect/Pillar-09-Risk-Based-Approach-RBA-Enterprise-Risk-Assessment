# Topic: Appendix C High-Risk Client Category Classifier (HNW, Bearer Share, PEP, MSB, Crypto)
# Keywords/Synonyms: Appendix C, Client Inherent Risk, HNW, Bearer Share Company, International PEP
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [2]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
HIGH_RISK_CLIENT_TYPES = {"HNW_INDIVIDUAL", "BEARER_SHARE_COMPANY", "INTERNATIONAL_PEP", "MSB", "CASINO", "ARMS_DEALER", "DIGITAL_CURRENCY_PROVIDER"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ClassifyAppendixCClients",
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
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def classify_appendix_c_client(client_category: str, ssm_client=None):
    verify_account_lock()
    cat = client_category.upper()
    rating = "HIGH" if cat in HIGH_RISK_CLIENT_TYPES else "LOW_TO_MODERATE"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/appendix-c-client"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"category": cat, "rating": rating}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"client_category": cat, "inherent_client_risk": rating}
    except ClientError as exc:
        raise RuntimeError(f"Client save error: {exc.response['Error']['Code']}") from exc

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
