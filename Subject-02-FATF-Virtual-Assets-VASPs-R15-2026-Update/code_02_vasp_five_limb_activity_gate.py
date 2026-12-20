# Topic: VASP Five-Limb Functional Definition & Government Authority Licensing Gate
# Keywords/Synonyms: VASP Definition, Five Limbs, Competent Authority, No SRB Supervision, R15
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [1, 2, 3, 4]

import json
import os
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
VASP_FIVE_LIMBS = {"VA_FIAT_EXCHANGE", "VA_VA_EXCHANGE", "VA_TRANSFER", "VA_SAFEKEEPING_CUSTODY", "ICO_FINANCIAL_SERVICES"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceVASPLicensingGate",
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
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def verify_vasp_licensing_and_supervisor(activity_limb: str, licensed_by_gov_authority: bool, supervised_only_by_srb: bool, ssm_client=None):
    verify_account_lock()
    if activity_limb.upper() in VASP_FIVE_LIMBS:
        if not licensed_by_gov_authority:
            raise ValueError("FATF Rec 15 Violation: VASP must be licensed/registered by a Competent Authority")
        if supervised_only_by_srb:
            raise ValueError("FATF Rec 15 Violation: Self-Regulatory Body (SRB) cannot substitute government VASP supervision")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/licensing-gate"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"limb": activity_limb.upper(), "licensed": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"vasp_authorization": "VERIFIED", "limb": activity_limb.upper()}
    except ClientError as exc:
        raise RuntimeError(f"Licensing gate error: {exc.response['Error']['Code']}") from exc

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
