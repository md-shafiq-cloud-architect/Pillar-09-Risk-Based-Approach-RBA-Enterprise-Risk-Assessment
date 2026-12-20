# Topic: Appendix J Three-Tier & Five-Tier Residual Risk Matrix Calculator
# Keywords/Synonyms: Appendix J, 3-Tier Approach, 5-Tier Approach, Residual Risk Matrix
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [2, 3]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CalculateAppendixJResidualMatrix",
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

def compute_appendix_j_residual_risk(control_pct: int, scale_tiers: int = 5, ssm_client=None):
    verify_account_lock()
    if scale_tiers == 3:
        rating = "LOW" if control_pct in range(90, 101) else ("MODERATE" if control_pct in range(80, 90) else "HIGH")
    elif scale_tiers == 5:
        if control_pct in range(95, 101): rating = "LOW"
        elif control_pct in range(90, 95): rating = "LOW_TO_MODERATE"
        elif control_pct in range(85, 90): rating = "MODERATE"
        elif control_pct in range(80, 85): rating = "MODERATE_TO_HIGH"
        else: rating = "HIGH"
    else:
        raise ValueError("Scale tiers must be 3 or 5 per Wolfsberg Appendix J")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/appendix-j-matrix"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"tiers": scale_tiers, "rating": rating}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"residual_rating": rating, "control_pct": control_pct}
    except ClientError as exc:
        raise RuntimeError(f"Matrix save error: {exc.response['Error']['Code']}") from exc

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
