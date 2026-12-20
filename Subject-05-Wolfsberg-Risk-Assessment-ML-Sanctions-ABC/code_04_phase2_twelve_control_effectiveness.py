# Topic: Phase 2 Twelve-Domain Internal Control Effectiveness Scorer (Appendix I & Effectiveness)
# Keywords/Synonyms: Phase 2 Internal Controls, Three Lines of Defence, Control Weighting, Effectiveness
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
            "Sid": "ComputePhase2ControlScore",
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
        raise PermissionError(f"Rogue account rejected: {account}")
    return account

def evaluate_phase2_control_strength(kyc_pct: float, monitoring_pct: float, policies_pct: float, other_7_domains_avg_pct: float, effectiveness_tested: bool, ssm_client=None):
    verify_account_lock()
    if not effectiveness_tested:
        raise ValueError("Wolfsberg Effectiveness Statement: Controls must be tested for operational effectiveness, not paper design")
    strength = round((kyc_pct * 0.25) + (monitoring_pct * 0.25) + (policies_pct * 0.15) + (other_7_domains_avg_pct * 0.35), 2)
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/phase2-controls"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"control_strength_pct": strength}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"control_strength_pct": strength, "effectiveness_verified": True}
    except ClientError as exc:
        raise RuntimeError(f"Phase 2 save error: {exc.response['Error']['Code']}") from exc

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
