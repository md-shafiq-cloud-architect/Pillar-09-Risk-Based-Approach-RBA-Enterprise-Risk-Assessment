# Topic: Appendix G Other Qualitative Risk Detector (IT Integration, AML Staff Turnover, Offshoring)
# Keywords/Synonyms: Appendix G, Qualitative Risks, IT System Integration, Employee Turnover, Offshoring
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [3]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ScoreAppendixGQualitativeRisks",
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

def evaluate_appendix_g_qualitative_risk(it_migration_active: bool, high_aml_staff_turnover: bool, alert_backlog_present: bool, ssm_client=None):
    verify_account_lock()
    risk_triggers = sum([it_migration_active, high_aml_staff_turnover, alert_backlog_present])
    qual_rating = "HIGH" if risk_triggers in (2, 3) else ("MODERATE" if risk_triggers == 1 else "LOW")
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/appendix-g-qualitative"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"triggers": risk_triggers, "rating": qual_rating}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"qualitative_risk": qual_rating, "active_triggers": risk_triggers}
    except ClientError as exc:
        raise RuntimeError(f"Qualitative save error: {exc.response['Error']['Code']}") from exc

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
