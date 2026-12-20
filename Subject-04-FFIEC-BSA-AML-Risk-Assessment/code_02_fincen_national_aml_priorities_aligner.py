# Topic: FinCEN National AML/CFT Priorities Alignment Engine (AMLA 2020 / 31 CFR 1020.210)
# Keywords/Synonyms: National AML/CFT Priorities, FinCEN Priorities, AMLA 2020, Risk Alignment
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
            "Sid": "AlignFinCENNationalPriorities",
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
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def verify_national_priorities_integration(priorities_incorporated: bool, priority_count: int, ssm_client=None):
    verify_account_lock()
    if not priorities_incorporated or priority_count < 1:
        raise ValueError("31 CFR 1020.210 Violation: Bank Risk Assessment must incorporate FinCEN National AML/CFT Priorities")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar09/ra/national-priorities"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"aligned": True, "count": priority_count}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"priorities_alignment": "VERIFIED", "incorporated_count": priority_count}
    except ClientError as exc:
        raise RuntimeError(f"Priorities save error: {exc.response['Error']['Code']}") from exc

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
