# Topic: Bribery & Corruption (ABC 2023) Third-Party Intermediary & Public Official Gate
# Keywords/Synonyms: Bribery and Corruption, ABC Guidance 2023, Third-Party Agents, Public Officials
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceWolfsbergABCGate",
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
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def validate_abc_third_party_risk(uses_third_party_agent: bool, agent_dd_passed: bool, public_official_gift_logged: bool, ssm_client=None):
    verify_account_lock()
    if uses_third_party_agent and not agent_dd_passed:
        raise ValueError("Wolfsberg ABC 2023 Violation: Third-party intermediary requires enhanced anti-bribery due diligence")
    if not public_official_gift_logged:
        raise ValueError("Wolfsberg Q5 Violation: Gifts/hospitality involving public officials must be logged and vetted")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/abc-gate"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"abc_compliant": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"abc_status": "VERIFIED", "intermediary_cleared": True}
    except ClientError as exc:
        raise RuntimeError(f"ABC save error: {exc.response['Error']['Code']}") from exc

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
