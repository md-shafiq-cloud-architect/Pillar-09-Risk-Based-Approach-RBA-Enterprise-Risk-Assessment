# Topic: Risk-Based Supervisory Examination Cycle Scheduler (US FBA / UK FCA SAMLP / AUSTRAC)
# Keywords/Synonyms: Examination Frequency, US FBA 12-18 Months, UK FCA SAMLP, AUSTRAC, Annex 1
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-03-FATF-Banking-RBA
# Linked Notes: Subject-03 -> Notes [4]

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
            "Sid": "ScheduleSupervisoryExamination",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter"],
            "Resource": "arn:aws:ssm:*:*:parameter/fatf/pillar09/banking/*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=AWS_REGION)
    account = client.get_caller_identity().get("Account")
    if account != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {account}")
    return account

def validate_examination_cycle(regime: str, months_since_last_exam: int, bad_news_trigger: bool, ssm_client=None):
    verify_account_lock()
    reg = regime.upper()
    if reg == "US_FBA" and months_since_last_exam > 18:
        raise ValueError("US FBA Statutory Rule (12 USC 1820(d)): Full-scope exam overdue (>18 months)")
    if bad_news_trigger:
        action = "IMMEDIATE_AD_HOC_INSPECTION"
    else:
        action = "SCHEDULED_CYCLE_COMPLIANT"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/fatf/pillar09/banking/exam-schedule"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"regime": reg, "action": action}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"exam_status": action, "regime": reg}
    except ClientError as exc:
        raise RuntimeError(f"Schedule save error: {exc.response['Error']['Code']}") from exc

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
