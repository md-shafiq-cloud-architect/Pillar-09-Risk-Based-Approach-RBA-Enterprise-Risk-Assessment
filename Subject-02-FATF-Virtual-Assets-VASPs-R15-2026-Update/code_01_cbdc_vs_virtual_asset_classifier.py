# Topic: CBDC vs Virtual Asset (VA) & NFT/Loyalty Point Regulatory Scope Classifier
# Keywords/Synonyms: CBDC, Virtual Asset, NFT, Loyalty Points, FATF VASP Guidance
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [1, 2, 3]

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
            "Sid": "ClassifyVirtualAssetScope",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:GetParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar09/vasp/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    caller_id = client.get_caller_identity().get("Account")
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def classify_digital_asset_scope(asset_type: str, used_for_payment_or_investment: bool, ssm_client=None):
    verify_account_lock()
    atype = asset_type.upper()
    if atype in {"CBDC", "DIGITAL_FIAT", "AIRLINE_MILES"}:
        regulated_as_va = False
    elif atype == "NFT":
        regulated_as_va = used_for_payment_or_investment
    elif atype in {"CRYPTOCURRENCY", "STABLECOIN", "ICO_TOKEN"}:
        regulated_as_va = True
    else:
        raise ValueError(f"Unknown digital asset category: {asset_type}")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/asset-scope"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"asset": atype, "is_va": regulated_as_va}), Type="String", Overwrite=True)
        if ("ssm", param_name) not in CREATED_RESOURCES:
            CREATED_RESOURCES.append(("ssm", param_name))
        return {"asset_type": atype, "regulated_as_virtual_asset": regulated_as_va}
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
