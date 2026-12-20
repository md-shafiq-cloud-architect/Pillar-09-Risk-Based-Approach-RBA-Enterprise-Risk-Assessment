# Topic: Three-Step Counterparty VASP Due Diligence & Sunrise Issue First-Party Guard (Figure 1)
# Keywords/Synonyms: Counterparty VASP Due Diligence, Figure 1, Sunrise Issue, First-Party Transfer
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-02-FATF-VAs-VASPs
# Linked Notes: Subject-02 -> Notes [5, 7]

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
            "Sid": "EnforceCounterpartyVASPDD",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def evaluate_counterparty_vasp_dd(counterparty_data_security_verified: bool, sunrise_jurisdiction_no_rule: bool, first_party_only: bool, ssm_client=None):
    verify_account_lock()
    if not counterparty_data_security_verified:
        raise ValueError("FATF Figure 1 Block: Cannot transmit PII to counterparty VASP lacking data privacy safeguards")
    if sunrise_jurisdiction_no_rule and not first_party_only:
        raise ValueError("FATF Sunrise Issue Control: Restrict transfers to first-party customer wallets when counterparty lacks Travel Rule")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/vasp/counterparty-dd"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"dd_passed": True, "sunrise_safe": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"counterparty_status": "VERIFIED", "first_party_restricted": sunrise_jurisdiction_no_rule}
    except ClientError as exc:
        raise RuntimeError(f"Counterparty DD error: {exc.response['Error']['Code']}") from exc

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
