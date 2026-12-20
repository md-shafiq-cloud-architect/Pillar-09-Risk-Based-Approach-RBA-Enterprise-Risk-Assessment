# Topic: Appendix F & Country Risk FAQs Four-Tier Geography & Tax Evasion Risk Evaluator
# Keywords/Synonyms: Appendix F, Country Risk FAQs, Four Risk Tiers, Tax Evasion, Activity Nexus
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [3]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
COUNTRY_TIERS = {"HIGHER_RISK", "HIGH_RISK", "MODERATE_RISK", "LOW_RISK"}

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EvaluateAppendixFCountryRisk",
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

def evaluate_country_and_tax_risk(country_tier: str, blanket_geo_ban: bool, tax_evasion_red_flags: bool, ssm_client=None):
    verify_account_lock()
    tier = country_tier.upper()
    if tier not in COUNTRY_TIERS:
        raise ValueError(f"Appendix F Violation: Invalid country tier {country_tier}")
    if blanket_geo_ban:
        raise ValueError("Wolfsberg Country Risk FAQs Violation: Evaluate actual client activity rather than blanket geo-bans")
    if tax_evasion_red_flags:
        raise ValueError("Wolfsberg Tax Evasion Alert: Unexplained offshore tax-evasion indicators detected")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/appendix-f-country"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"tier": tier, "tax_clear": True}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"country_tier": tier, "activity_assessment": "VERIFIED"}
    except ClientError as exc:
        raise RuntimeError(f"Country save error: {exc.response['Error']['Code']}") from exc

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
