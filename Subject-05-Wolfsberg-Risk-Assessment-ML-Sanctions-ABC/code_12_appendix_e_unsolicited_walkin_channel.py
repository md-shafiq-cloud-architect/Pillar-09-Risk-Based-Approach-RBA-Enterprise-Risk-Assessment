# Topic: Appendix E Delivery Channel Risk Scorer (Unsolicited Walk-Ins & Non-Face-to-Face)
# Keywords/Synonyms: Appendix E, Delivery Channels, Unsolicited Walk-Ins, Non-Face-to-Face
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-05-Wolfsberg-Risk-Assessment
# Linked Notes: Subject-05 -> Notes [2]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []

LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ScoreAppendixEChannels",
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
        raise PermissionError(f"Account check failed: {account}")
    return account

def evaluate_appendix_e_channel(is_unsolicited_walkin: bool, non_face_to_face: bool, digital_liveness_verified: bool, ssm_client=None):
    verify_account_lock()
    if non_face_to_face and not digital_liveness_verified:
        raise ValueError("Wolfsberg Appendix E Violation: Non-face-to-face onboarding requires verified liveness controls")
    channel_risk = "HIGH" if (is_unsolicited_walkin or non_face_to_face) else "LOW"
    client = ssm_client or boto3.client("ssm", region_name=AWS_REGION)
    param_name = "/wolfsberg/pillar09/appendix-e-channel"
    try:
        client.put_parameter(Name=param_name, Value=json.dumps({"channel_risk": channel_risk}), Type="String", Overwrite=True)
        CREATED_RESOURCES.append(("ssm", param_name))
        return {"channel_risk": channel_risk, "onboarding_cleared": True}
    except ClientError as exc:
        raise RuntimeError(f"Channel save error: {exc.response['Error']['Code']}") from exc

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
