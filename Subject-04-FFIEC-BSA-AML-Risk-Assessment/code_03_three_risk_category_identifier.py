# Topic: Step 1 Specific Risk Category Identification (Products, Customers, Geographies)
# Keywords/Synonyms: Products and Services, Customers, Geographic Locations, Step 1 Identification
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
            "Sid": "IdentifyThreeRiskCategories",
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
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def identify_specific_risk_categories(products_inventoried: bool, customers_segmented: bool, geographies_mapped: bool, ssm_client=None):
    verify_account_lock()
    if not (products_inventoried and customers_segmented and geographies_mapped):
        raise ValueError("FFIEC Step 1 Violation: Products/Services, Customers, and Geographic Locations must all be identified")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar09/ra/step1-identification"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"step_1": "COMPLETE"}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"step_1_identification": "COMPLETE", "categories_verified": 3}
    except ClientError as exc:
        raise RuntimeError(f"Step 1 save error: {exc.response['Error']['Code']}") from exc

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
