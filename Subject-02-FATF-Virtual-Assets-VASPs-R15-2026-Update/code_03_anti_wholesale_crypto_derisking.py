# Topic: Technology-Neutrality & Anti-Wholesale VASP De-Risking Banking Gate
# Keywords/Synonyms: Wholesale De-risking, Technology-Neutrality, Level-Playing Field, Bank Access
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [2]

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
            "Sid": "PreventWholesaleCryptoDeRisking",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar09/vasp/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Unauthorized account blocked: {account}")
    return account

def evaluate_vasp_banking_access(blanket_sector_rejection: bool, individual_vasp_cdd_passed: bool, ssm_client=None):
    verify_account_lock()
    if blanket_sector_rejection:
        raise ValueError("FATF RBA Violation: Wholesale de-risking of entire VASP sector without case-by-case assessment prohibited")
    if not individual_vasp_cdd_passed:
        raise ValueError("Banking CDD Block: Individual VASP failed risk-based due diligence")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/anti-derisking"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"technology_neutral": True, "access": "GRANTED"}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"banking_relationship": "APPROVED", "policy": "CASE_BY_CASE_RBA"}
    except ClientError as exc:
        raise RuntimeError(f"Banking access save error: {exc.response['Error']['Code']}") from exc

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
