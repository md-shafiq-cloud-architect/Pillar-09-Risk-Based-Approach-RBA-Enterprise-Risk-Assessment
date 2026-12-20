# Topic: Board, Senior Management & Staff Risk Assessment Distribution S3 Audit Trail (Page 1)
# Keywords/Synonyms: Board Communication, Senior Management, Appropriate Personnel, S3
# Cloud, Pillar & Subject: AWS | Pillar-09-RBA-Risk-Assessment | Subject-04-FFIEC-Risk-Assessment
# Linked Notes: Subject-04 -> Notes [1]

import json, os, boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = os.environ.get("EXPECTED_ACCOUNT_ID", "123456789012")
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1")
CREATED_RESOURCES = []
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "StoreBoardDistributionS3", "Effect": "Allow", "Action": ["s3:CreateBucket", "s3:PutObject", "s3:DeleteObject", "s3:DeleteBucket"], "Resource": "arn:aws:s3:::ffiec-board-dist-*"}]}

def verify_account_lock(sts_client=None):
    caller = (sts_client or boto3.client("sts", region_name=AWS_REGION)).get_caller_identity().get("Account")
    if caller != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller}")
    return caller

def verify_risk_assessment_dissemination(sent_to_board: bool, sent_to_management: bool, shared_with_compliance_staff: bool, s3_client=None):
    verify_account_lock()
    if not (sent_to_board and sent_to_management and shared_with_compliance_staff):
        raise ValueError("FFIEC Page 1 Violation: Risk assessment must be communicated to Board, management, and staff")
    client = s3_client or boto3.client("s3", region_name=AWS_REGION)
    bucket = f"ffiec-board-dist-{EXPECTED_ACCOUNT_ID}"
    try:
        client.create_bucket(Bucket=bucket)
        client.put_object(Bucket=bucket, Key="distribution-log.json", Body=json.dumps({"notified": 3}))
        CREATED_RESOURCES.append(("s3", bucket))
        return {"communication_status": "DISSEMINATED", "stakeholders_notified": 3}
    except ClientError as exc:
        raise RuntimeError(f"S3 error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(s3_client=None):
    client = s3_client or boto3.client("s3", region_name=AWS_REGION)
    for rtype, rid in reversed(CREATED_RESOURCES):
        if rtype == "s3":
            try:
                client.delete_object(Bucket=rid, Key="distribution-log.json")
                client.delete_bucket(Bucket=rid)
            except ClientError: pass
    CREATED_RESOURCES.clear()
    return True
