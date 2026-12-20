# Topic: Consolidated Enterprise-Wide BSA/AML Risk Assessment Roll-Up Engine (FFIEC Page 4)
# Keywords/Synonyms: Consolidated BSA/AML Risk Assessment, Enterprise-Wide, Subsidiaries, Page 4
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "ComputeConsolidatedEnterpriseRisk", "Effect": "Allow", "Action": ["ssm:PutParameter", "ssm:DeleteParameter"], "Resource": "arn:aws:ssm:*:*:parameter/ffiec/pillar09/ra/*"}]}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Account lock mismatch: {account}")
    return account

def compute_consolidated_group_risk(entity_risk_scores: dict, ssm_client=None):
    verify_account_lock()
    if len(entity_risk_scores) in (0, 1):
        raise ValueError("FFIEC Page 4 Rule: Consolidated risk assessment requires multiple subsidiaries")
    peak_risk = max(entity_risk_scores.values())
    consolidated_rating = "HIGH" if peak_risk == 3 else ("MODERATE" if peak_risk == 2 else "LOW")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/ffiec/pillar09/ra/consolidated-rollup"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"rating": consolidated_rating, "entities": len(entity_risk_scores)}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"consolidated_rating": consolidated_rating, "entities_aggregated": len(entity_risk_scores)}
    except ClientError as exc:
        raise RuntimeError(f"Consolidated save error: {exc.response['Error']['Code']}") from exc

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
