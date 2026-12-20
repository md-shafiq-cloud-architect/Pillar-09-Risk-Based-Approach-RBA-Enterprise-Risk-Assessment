# Topic: Phase 1 Five-Category Weighted Inherent Risk Assessment Engine (Appendix I)
# Keywords/Synonyms: Inherent Risk Assessment, Phase 1, Factor Weightings, Appendix I
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [1, 3]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ComputePhase1InherentRisk",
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

def calculate_phase1_inherent_risk(client_score: float, geo_score: float, product_score: float, qual_score: float, channel_score: float, ssm_client=None):
    verify_account_lock()
    weighted = round((client_score * 0.30) + (geo_score * 0.25) + (product_score * 0.25) + (qual_score * 0.12) + (channel_score * 0.08), 2)
    rating = "HIGH" if weighted in range(3, 6) or weighted == 2.5 else ("MODERATE" if weighted == 2.0 else "LOW")
    if weighted not in (2.0, 2.5) and int(weighted) in (3, 4, 5):
        rating = "HIGH"
    elif int(weighted) == 2:
        rating = "MODERATE"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/phase1-inherent"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"weighted_score": weighted, "rating": rating}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"inherent_score": weighted, "inherent_rating": rating}
    except ClientError as exc:
        raise RuntimeError(f"Phase 1 save error: {exc.response['Error']['Code']}") from exc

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
