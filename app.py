import os
import json
import uuid
import logging
from datetime import datetime
from flask import Flask, request, render_template_string, jsonify, send_file
from io import BytesIO

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    boto3 = None
    ClientError = Exception


# ==========================================================
# APPLICATION CONFIGURATION
# ==========================================================

app = Flask(__name__)
app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    "local-development-only-change-this"
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("CloudSecurityGateway")

INCIDENTS = []
ALERTS = []

AWS_REGION = os.environ.get("AWS_DEFAULT_REGION", "ap-south-1")


# ==========================================================
# INCIDENT RESPONSE RUNBOOK
# ==========================================================

RUNBOOK = {
    "Detection": {
        "description": "Identify suspicious AWS activities and security misconfigurations.",
        "steps": [
            "Monitor AWS CloudTrail API activity.",
            "Monitor EventBridge security events.",
            "Identify unexpected S3 bucket policy modifications.",
            "Detect security groups allowing unrestricted inbound traffic.",
            "Generate alerts through Amazon SNS.",
            "Record the incident timestamp and affected resource."
        ]
    },

    "Analysis": {
        "description": "Investigate the incident and determine its impact.",
        "steps": [
            "Identify the affected AWS resource.",
            "Review CloudTrail event history.",
            "Identify the IAM user or role responsible.",
            "Determine whether unauthorized access occurred.",
            "Check whether sensitive information was exposed.",
            "Assign incident severity: Low, Medium, High or Critical."
        ]
    },

    "Containment": {
        "description": "Limit the incident and prevent additional damage.",
        "steps": [
            "Enable S3 Block Public Access.",
            "Remove unauthorized public bucket policies.",
            "Revoke unrestricted security group ingress rules.",
            "Restrict compromised IAM credentials when necessary.",
            "Preserve logs and incident evidence.",
            "Notify the security administrator."
        ]
    },

    "Eradication": {
        "description": "Remove the root cause of the security incident.",
        "steps": [
            "Remove unauthorized configurations.",
            "Review IAM permissions.",
            "Rotate compromised access credentials.",
            "Remove malicious bucket policies.",
            "Correct insecure network configurations.",
            "Review other resources for similar vulnerabilities."
        ]
    },

    "Recovery": {
        "description": "Restore secure operations and verify the environment.",
        "steps": [
            "Verify S3 public access restrictions.",
            "Verify security group configurations.",
            "Restore legitimate business access.",
            "Check application availability.",
            "Continue monitoring CloudTrail events.",
            "Document lessons learned."
        ]
    }
}


MANUAL_GUIDELINES = [
    {
        "title": "S3 Bucket Public Exposure",
        "steps": [
            "Open AWS Management Console.",
            "Navigate to Amazon S3.",
            "Select the affected bucket.",
            "Open Permissions.",
            "Enable all Block Public Access settings.",
            "Review and remove unauthorized bucket policies.",
            "Check bucket ACL permissions.",
            "Review CloudTrail logs for unauthorized access.",
            "Verify that the bucket is no longer publicly accessible."
        ]
    },

    {
        "title": "Overly Permissive Security Group",
        "steps": [
            "Open AWS Management Console.",
            "Navigate to EC2.",
            "Select Security Groups.",
            "Identify the affected security group.",
            "Open Inbound Rules.",
            "Find unrestricted SSH or RDP access.",
            "Remove unauthorized 0.0.0.0/0 and ::/0 rules.",
            "Allow only approved trusted IP ranges.",
            "Save changes and verify connectivity."
        ]
    },

    {
        "title": "Lambda Automation Failure",
        "steps": [
            "Open AWS Lambda.",
            "Select the failed remediation function.",
            "Review CloudWatch execution logs.",
            "Check IAM permissions.",
            "Verify the affected resource still exists.",
            "Manually remediate the security issue.",
            "Test the function after correcting the problem."
        ]
    },

    {
        "title": "SNS Notification Failure",
        "steps": [
            "Open Amazon SNS.",
            "Select the security notification topic.",
            "Check topic subscriptions.",
            "Verify subscription confirmation.",
            "Review the Lambda execution logs.",
            "Check SNS publishing permissions.",
            "Send a test notification."
        ]
    }
]


# ==========================================================
# AUTOMATED PLAYBOOK 1: S3 REMEDIATION
# ==========================================================

def remediate_s3_public_access(bucket_name, dry_run=True):

    result = {
        "playbook": "S3 Public Access Remediation",
        "resource": bucket_name,
        "status": "Pending",
        "actions": []
    }

    if dry_run:
        result["status"] = "Simulation Successful"

        result["actions"] = [
            "Identified potentially exposed S3 bucket.",
            "Enable Block Public Access.",
            "Review and remove public bucket policy.",
            "Verify bucket access restrictions."
        ]

        return result

    if boto3 is None:
        raise RuntimeError("Boto3 is required for AWS remediation.")

    s3 = boto3.client("s3", region_name=AWS_REGION)

    # Enable all public access restrictions.

    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True
        }
    )

    result["actions"].append(
        "Enabled all S3 Block Public Access settings."
    )

    # Remove potentially unauthorized bucket policy.

    try:
        s3.delete_bucket_policy(Bucket=bucket_name)

        result["actions"].append(
            "Removed bucket policy. Review and restore legitimate policy if required."
        )

    except ClientError as error:

        error_code = error.response.get(
            "Error", {}
        ).get("Code", "")

        if error_code not in (
            "NoSuchBucketPolicy",
            "NoSuchBucketPolicyException"
        ):
            raise

        result["actions"].append(
            "No bucket policy existed."
        )

    result["status"] = "Remediation Completed"

    return result


# ==========================================================
# AUTOMATED PLAYBOOK 2: SECURITY GROUP REMEDIATION
# ==========================================================

def remediate_security_group(group_id, dry_run=True):

    result = {
        "playbook": "Security Group Remediation",
        "resource": group_id,
        "status": "Pending",
        "actions": []
    }

    if dry_run:

        result["status"] = "Simulation Successful"

        result["actions"] = [
            "Identified unrestricted SSH/RDP access.",
            "Inspect inbound security group rules.",
            "Remove public access from SSH/RDP ports.",
            "Verify remaining network access."
        ]

        return result

    if boto3 is None:
        raise RuntimeError("Boto3 is required for AWS remediation.")

    ec2 = boto3.client("ec2", region_name=AWS_REGION)

    response = ec2.describe_security_groups(
        GroupIds=[group_id]
    )

    groups = response.get("SecurityGroups", [])

    if not groups:
        raise ValueError("Security group not found.")

    group = groups[0]

    permissions_to_revoke = []

    for permission in group.get("IpPermissions", []):

        protocol = permission.get("IpProtocol")

        # Only remove unrestricted SSH/RDP access.

        ports = []

        if protocol == "-1":
            ports = [22, 3389]

        else:

            from_port = permission.get("FromPort", 0)
            to_port = permission.get("ToPort", 65535)

            if from_port <= 22 <= to_port:
                ports.append(22)

            if from_port <= 3389 <= to_port:
                ports.append(3389)

        for port in ports:

            restricted_permission = {
                "IpProtocol": "tcp",
                "FromPort": port,
                "ToPort": port
            }

            for ip_range in permission.get("IpRanges", []):

                if ip_range.get("CidrIp") == "0.0.0.0/0":

                    restricted_permission.setdefault(
                        "IpRanges", []
                    ).append({
                        "CidrIp": "0.0.0.0/0"
                    })

            for ipv6_range in permission.get("Ipv6Ranges", []):

                if ipv6_range.get("CidrIpv6") == "::/0":

                    restricted_permission.setdefault(
                        "Ipv6Ranges", []
                    ).append({
                        "CidrIpv6": "::/0"
                    })

            if len(restricted_permission) > 3:

                permissions_to_revoke.append(
                    restricted_permission
                )

    if permissions_to_revoke:

        ec2.revoke_security_group_ingress(
            GroupId=group_id,
            IpPermissions=permissions_to_revoke
        )

        result["actions"].append(
            "Removed unrestricted SSH/RDP inbound access."
        )

    else:

        result["actions"].append(
            "No unrestricted SSH/RDP access found."
        )

    result["status"] = "Remediation Completed"

    return result


# ==========================================================
# CLOUDFORMATION TEMPLATE GENERATOR
# ==========================================================

def generate_cloudformation():

    alert_lambda_code = r'''
import json
import os
import boto3

sns = boto3.client("sns")

def lambda_handler(event, context):

    topic = os.environ["SNS_TOPIC_ARN"]

    detail = event.get("detail", {})

    message = {
        "alert": "Suspicious AWS API Activity",
        "event_source": detail.get("eventSource"),
        "event_name": detail.get("eventName"),
        "user": detail.get("userIdentity", {}),
        "time": event.get("time"),
        "region": event.get("region"),
        "resources": event.get("resources", [])
    }

    sns.publish(
        TopicArn=topic,
        Subject="AWS Security Incident Alert",
        Message=json.dumps(message, default=str, indent=2)
    )

    return {
        "statusCode": 200,
        "body": "Security alert sent"
    }
'''

    s3_lambda_code = r'''
import boto3
import os

s3 = boto3.client("s3")

def lambda_handler(event, context):

    bucket = event.get("bucket")

    if not bucket:
        bucket = event.get("detail", {}).get(
            "requestParameters", {}
        ).get("bucketName")

    if not bucket:
        return {"status": "No bucket identified"}

    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True
        }
    )

    try:
        s3.delete_bucket_policy(Bucket=bucket)
    except Exception as error:
        print("Policy removal:", str(error))

    return {
        "status": "S3 public access restricted",
        "bucket": bucket
    }
'''

    sg_lambda_code = r'''
import boto3

ec2 = boto3.client("ec2")

def lambda_handler(event, context):

    detail = event.get("detail", {})

    group_id = detail.get(
        "requestParameters", {}
    ).get("groupId")

    if not group_id:
        group_id = event.get("group_id")

    if not group_id:
        return {"status": "No security group identified"}

    groups = ec2.describe_security_groups(
        GroupIds=[group_id]
    )["SecurityGroups"]

    revoke = []

    for permission in groups[0].get("IpPermissions", []):

        protocol = permission.get("IpProtocol")

        if protocol == "-1":
            ports = [22, 3389]
        else:
            start = permission.get("FromPort", 0)
            end = permission.get("ToPort", 65535)

            ports = [
                port for port in [22, 3389]
                if start <= port <= end
            ]

        for port in ports:

            rule = {
                "IpProtocol": "tcp",
                "FromPort": port,
                "ToPort": port
            }

            for item in permission.get("IpRanges", []):

                if item.get("CidrIp") == "0.0.0.0/0":
                    rule.setdefault("IpRanges", []).append(
                        {"CidrIp": "0.0.0.0/0"}
                    )

            for item in permission.get("Ipv6Ranges", []):

                if item.get("CidrIpv6") == "::/0":
                    rule.setdefault("Ipv6Ranges", []).append(
                        {"CidrIpv6": "::/0"}
                    )

            if len(rule) > 3:
                revoke.append(rule)

    if revoke:

        ec2.revoke_security_group_ingress(
            GroupId=group_id,
            IpPermissions=revoke
        )

    return {
        "status": "Security group remediation completed",
        "group": group_id
    }
'''

    template = {

        "AWSTemplateFormatVersion": "2010-09-09",

        "Description": (
            "Cloud Security Incident Response Monitoring "
            "and Automated Remediation Stack"
        ),

        "Resources": {

            # SNS TOPIC

            "SecurityAlertTopic": {
                "Type": "AWS::SNS::Topic",
                "Properties": {
                    "DisplayName": "Cloud Security Alerts"
                }
            },

            # INTENTIONALLY MISCONFIGURED TEST S3 BUCKET
            # No public policy or ACL is created.

            "VulnerableTestBucket": {
                "Type": "AWS::S3::Bucket",
                "Properties": {
                    "PublicAccessBlockConfiguration": {
                        "BlockPublicAcls": False,
                        "IgnorePublicAcls": False,
                        "BlockPublicPolicy": False,
                        "RestrictPublicBuckets": False
                    },
                    "BucketEncryption": {
                        "ServerSideEncryptionConfiguration": [
                            {
                                "ServerSideEncryptionByDefault": {
                                    "SSEAlgorithm": "AES256"
                                }
                            }
                        ]
                    }
                }
            },

            # TEST VPC

            "TestVPC": {
                "Type": "AWS::EC2::VPC",
                "Properties": {
                    "CidrBlock": "10.0.0.0/16",
                    "EnableDnsSupport": True,
                    "EnableDnsHostnames": True
                }
            },

            # INTENTIONALLY OVERLY PERMISSIVE TEST SECURITY GROUP
            # Not attached to any running instance.

            "VulnerableTestSecurityGroup": {
                "Type": "AWS::EC2::SecurityGroup",
                "Properties": {
                    "GroupDescription": "Isolated security testing group",
                    "VpcId": {
                        "Ref": "TestVPC"
                    },
                    "SecurityGroupIngress": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 22,
                            "ToPort": 22,
                            "CidrIp": "0.0.0.0/0"
                        }
                    ]
                }
            },

            # LAMBDA IAM ROLE

            "SecurityLambdaRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {
                                    "Service": ["lambda.amazonaws.com"]
                                },
                                "Action": "sts:AssumeRole"
                            }
                        ]
                    },

                    "Policies": [
                        {
                            "PolicyName": "SecurityAutomationPermissions",
                            "PolicyDocument": {
                                "Version": "2012-10-17",
                                "Statement": [

                                    {
                                        "Effect": "Allow",
                                        "Action": [
                                            "logs:CreateLogGroup",
                                            "logs:CreateLogStream",
                                            "logs:PutLogEvents"
                                        ],
                                        "Resource": "*"
                                    },

                                    {
                                        "Effect": "Allow",
                                        "Action": [
                                            "sns:Publish"
                                        ],
                                        "Resource": {
                                            "Ref": "SecurityAlertTopic"
                                        }
                                    },

                                    {
                                        "Effect": "Allow",
                                        "Action": [
                                            "s3:PutBucketPublicAccessBlock",
                                            "s3:DeleteBucketPolicy"
                                        ],
                                        "Resource": {
                                            "Fn::GetAtt": [
                                                "VulnerableTestBucket",
                                                "Arn"
                                            ]
                                        }
                                    },

                                    {
                                        "Effect": "Allow",
                                        "Action": [
                                            "ec2:DescribeSecurityGroups",
                                            "ec2:RevokeSecurityGroupIngress"
                                        ],
                                        "Resource": "*"
                                    }

                                ]
                            }
                        }
                    ]
                }
            },

            # ALERTING LAMBDA

            "SecurityAlertLambda": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "Runtime": "python3.12",
                    "Handler": "index.lambda_handler",
                    "Role": {
                        "Fn::GetAtt": [
                            "SecurityLambdaRole",
                            "Arn"
                        ]
                    },
                    "Timeout": 30,
                    "Environment": {
                        "Variables": {
                            "SNS_TOPIC_ARN": {
                                "Ref": "SecurityAlertTopic"
                            }
                        }
                    },
                    "Code": {
                        "ZipFile": alert_lambda_code
                    }
                }
            },

            # S3 REMEDIATION LAMBDA

            "S3RemediationLambda": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "Runtime": "python3.12",
                    "Handler": "index.lambda_handler",
                    "Role": {
                        "Fn::GetAtt": [
                            "SecurityLambdaRole",
                            "Arn"
                        ]
                    },
                    "Timeout": 30,
                    "Code": {
                        "ZipFile": s3_lambda_code
                    }
                }
            },

            # SECURITY GROUP REMEDIATION LAMBDA

            "SGRemediationLambda": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "Runtime": "python3.12",
                    "Handler": "index.lambda_handler",
                    "Role": {
                        "Fn::GetAtt": [
                            "SecurityLambdaRole",
                            "Arn"
                        ]
                    },
                    "Timeout": 30,
                    "Code": {
                        "ZipFile": sg_lambda_code
                    }
                }
            },

            # EVENTBRIDGE ALERT RULE

            "SecurityEventRule": {
                "Type": "AWS::Events::Rule",
                "Properties": {
                    "Description": "Monitor suspicious AWS API calls",
                    "State": "ENABLED",
                    "EventPattern": {
                        "source": [
                            "aws.s3",
                            "aws.ec2",
                            "aws.iam"
                        ],
                        "detail-type": [
                            "AWS API Call via CloudTrail"
                        ],
                        "detail": {
                            "eventName": [
                                "PutBucketPolicy",
                                "PutBucketAcl",
                                "AuthorizeSecurityGroupIngress",
                                "CreateAccessKey",
                                "CreateLoginProfile",
                                "AttachUserPolicy",
                                "PutUserPolicy"
                            ]
                        }
                    },
                    "Targets": [
                        {
                            "Id": "SecurityAlertTarget",
                            "Arn": {
                                "Fn::GetAtt": [
                                    "SecurityAlertLambda",
                                    "Arn"
                                ]
                            }
                        }
                    ]
                }
            },

            # AUTOMATIC S3 REMEDIATION RULE

            "S3RemediationRule": {
                "Type": "AWS::Events::Rule",
                "Properties": {
                    "State": "ENABLED",
                    "EventPattern": {
                        "source": ["aws.s3"],
                        "detail-type": [
                            "AWS API Call via CloudTrail"
                        ],
                        "detail": {
                            "eventSource": ["s3.amazonaws.com"],
                            "eventName": [
                                "PutBucketPolicy",
                                "PutBucketAcl"
                            ]
                        }
                    },
                    "Targets": [
                        {
                            "Id": "S3RemediationTarget",
                            "Arn": {
                                "Fn::GetAtt": [
                                    "S3RemediationLambda",
                                    "Arn"
                                ]
                            }
                        }
                    ]
                }
            },

            # AUTOMATIC SECURITY GROUP REMEDIATION RULE

            "SGRemediationRule": {
                "Type": "AWS::Events::Rule",
                "Properties": {
                    "State": "ENABLED",
                    "EventPattern": {
                        "source": ["aws.ec2"],
                        "detail-type": [
                            "AWS API Call via CloudTrail"
                        ],
                        "detail": {
                            "eventSource": ["ec2.amazonaws.com"],
                            "eventName": [
                                "AuthorizeSecurityGroupIngress"
                            ]
                        }
                    },
                    "Targets": [
                        {
                            "Id": "SGRemediationTarget",
                            "Arn": {
                                "Fn::GetAtt": [
                                    "SGRemediationLambda",
                                    "Arn"
                                ]
                            }
                        }
                    ]
                }
            },

            # LAMBDA INVOCATION PERMISSIONS

            "AlertLambdaPermission": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "Action": "lambda:InvokeFunction",
                    "FunctionName": {
                        "Ref": "SecurityAlertLambda"
                    },
                    "Principal": "events.amazonaws.com",
                    "SourceArn": {
                        "Fn::GetAtt": [
                            "SecurityEventRule",
                            "Arn"
                        ]
                    }
                }
            },

            "S3LambdaPermission": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "Action": "lambda:InvokeFunction",
                    "FunctionName": {
                        "Ref": "S3RemediationLambda"
                    },
                    "Principal": "events.amazonaws.com",
                    "SourceArn": {
                        "Fn::GetAtt": [
                            "S3RemediationRule",
                            "Arn"
                        ]
                    }
                }
            },

            "SGLambdaPermission": {
                "Type": "AWS::Lambda::Permission",
                "Properties": {
                    "Action": "lambda:InvokeFunction",
                    "FunctionName": {
                        "Ref": "SGRemediationLambda"
                    },
                    "Principal": "events.amazonaws.com",
                    "SourceArn": {
                        "Fn::GetAtt": [
                            "SGRemediationRule",
                            "Arn"
                        ]
                    }
                }
            }

        },

        "Outputs": {

            "SNSTopicARN": {
                "Value": {
                    "Ref": "SecurityAlertTopic"
                }
            },

            "TestBucketName": {
                "Value": {
                    "Ref": "VulnerableTestBucket"
                }
            },

            "SecurityGroupID": {
                "Value": {
                    "Ref": "VulnerableTestSecurityGroup"
                }
            },

            "AlertLambdaARN": {
                "Value": {
                    "Fn::GetAtt": [
                        "SecurityAlertLambda",
                        "Arn"
                    ]
                }
            }

        }
    }

    return template


# ==========================================================
# INCIDENT SIMULATION
# ==========================================================

def create_incident(incident_type):

    incident_id = str(uuid.uuid4())[:8].upper()

    incident = {
        "id": incident_id,
        "type": incident_type,
        "severity": "High",
        "status": "Detected",
        "timestamp": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
        "description": "",
        "resource": "Simulated AWS Resource"
    }

    if incident_type == "S3 Public Exposure":

        incident["description"] = (
            "Potentially exposed S3 bucket detected."
        )

    elif incident_type == "Security Group Misconfiguration":

        incident["description"] = (
            "Security group allows unrestricted SSH access."
        )

    elif incident_type == "Suspicious API Activity":

        incident["description"] = (
            "Suspicious AWS API activity detected."
        )

    else:

        incident["description"] = (
            "Unknown security incident."
        )

    INCIDENTS.insert(0, incident)

    ALERTS.insert(0, {
        "id": incident_id,
        "message": incident["description"],
        "timestamp": incident["timestamp"],
        "severity": "HIGH"
    })

    return incident


# ==========================================================
# DASHBOARD HTML
# ==========================================================

HTML = """
<!DOCTYPE html>
<html>
<head>

<title>Cloud Security Incident Response</title>

<meta name="viewport" content="width=device-width, initial-scale=1">

<style>

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    font-family: Arial, sans-serif;
    background: #f1f5f9;
    color: #1e293b;
}

header {
    background: #111827;
    color: white;
    padding: 25px;
}

header h1 {
    margin: 0;
}

header p {
    color: #cbd5e1;
}

.container {
    max-width: 1200px;
    margin: auto;
    padding: 22px;
}

.cards {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 15px;
}

.card {
    background: white;
    border-radius: 10px;
    padding: 20px;
    margin-bottom: 20px;
    box-shadow: 0 2px 8px rgba(0,0,0,0.05);
}

.card h3 {
    color: #475569;
    font-size: 15px;
}

.number {
    font-size: 30px;
    font-weight: bold;
    color: #2563eb;
}

button, .button {
    display: inline-block;
    border: none;
    background: #2563eb;
    color: white;
    padding: 11px 17px;
    border-radius: 6px;
    cursor: pointer;
    text-decoration: none;
    margin: 5px 3px;
    font-size: 14px;
}

button:hover, .button:hover {
    background: #1d4ed8;
}

.danger {
    background: #dc2626;
}

.success {
    background: #15803d;
}

textarea, input, select {
    width: 100%;
    padding: 12px;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    margin: 8px 0 15px;
}

pre {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    background: #0f172a;
    color: #d1fae5;
    padding: 15px;
    border-radius: 8px;
}

table {
    width: 100%;
    border-collapse: collapse;
}

td, th {
    padding: 12px;
    text-align: left;
    border-bottom: 1px solid #e2e8f0;
}

th {
    background: #f8fafc;
}

.phase {
    border-left: 4px solid #2563eb;
    padding: 12px;
    margin: 12px 0;
    background: #f8fafc;
}

.badge {
    background: #fee2e2;
    color: #991b1b;
    padding: 5px 9px;
    border-radius: 5px;
    font-size: 12px;
}

nav {
    background: #1e293b;
    padding: 12px;
}

nav a {
    color: white;
    text-decoration: none;
    margin: 8px;
    display: inline-block;
}

footer {
    text-align: center;
    padding: 25px;
    color: #64748b;
}

</style>
</head>

<body>

<header>

<h1>Cloud Security Incident Response</h1>

<p>Automated AWS Security Monitoring & Incident Management</p>

</header>

<nav>

<a href="#dashboard">Dashboard</a>
<a href="#incidents">Incidents</a>
<a href="#playbooks">Playbooks</a>
<a href="#cloudformation">CloudFormation</a>
<a href="#runbook">Runbook</a>
<a href="#manual">Manual Guide</a>

</nav>

<div class="container">

<section id="dashboard">

<h2>Security Dashboard</h2>

<div class="cards">

<div class="card">
<h3>Total Incidents</h3>
<div class="number">{{ incidents|length }}</div>
</div>

<div class="card">
<h3>Security Alerts</h3>
<div class="number">{{ alerts|length }}</div>
</div>

<div class="card">
<h3>Automated Playbooks</h3>
<div class="number">2</div>
</div>

<div class="card">
<h3>Response Phases</h3>
<div class="number">5</div>
</div>

</div>

<div class="card">

<h2>Environment Status</h2>

<p><strong>Application:</strong> Running</p>
<p><strong>Mode:</strong> Local Simulation</p>
<p><strong>Cloud Provider:</strong> Amazon Web Services</p>
<p><strong>Monitoring:</strong> CloudTrail + EventBridge (when deployed)</p>

</div>

</section>


<section id="incidents">

<div class="card">

<h2>Incident Detection & Simulation</h2>

<p>
Generate simulated security incidents to test the response workflow.
These actions do not modify real AWS resources.
</p>

<form method="POST" action="/simulate">

<select name="incident_type">

<option>S3 Public Exposure</option>

<option>Security Group Misconfiguration</option>

<option>Suspicious API Activity</option>

</select>

<button type="submit">Simulate Incident</button>

</form>

</div>


<div class="card">

<h2>Incident History</h2>

<table>

<tr>
<th>ID</th>
<th>Incident</th>
<th>Severity</th>
<th>Status</th>
<th>Time</th>
</tr>

{% for incident in incidents %}

<tr>

<td>{{ incident.id }}</td>

<td>{{ incident.type }}</td>

<td><span class="badge">{{ incident.severity }}</span></td>

<td>{{ incident.status }}</td>

<td>{{ incident.timestamp }}</td>

</tr>

{% else %}

<tr>
<td colspan="5">No incidents detected.</td>
</tr>

{% endfor %}

</table>

</div>

<div class="card">

<h2>Security Alerts</h2>

{% for alert in alerts %}

<div class="phase">

<strong>{{ alert.message }}</strong>

<p>Time: {{ alert.timestamp }}</p>

<span class="badge">{{ alert.severity }}</span>

</div>

{% else %}

<p>No alerts available.</p>

{% endfor %}

</div>

</section>


<section id="playbooks">

<h2>Automated Remediation Playbooks</h2>

<div class="card">

<h3>Playbook 1: S3 Public Access Remediation</h3>

<p>
Detect and restrict public access to an S3 bucket.
</p>

<form method="POST" action="/remediate/s3">

<label>S3 Bucket Name</label>

<input name="resource" placeholder="Enter S3 bucket name" required>

<label>Execution Mode</label>

<select name="mode">
<option value="simulation">Simulation</option>
<option value="aws">Real AWS Remediation</option>
</select>

<button type="submit">Execute S3 Playbook</button>

</form>

</div>


<div class="card">

<h3>Playbook 2: Security Group Remediation</h3>

<p>
Remove unrestricted SSH/RDP access from a security group.
</p>

<form method="POST" action="/remediate/sg">

<label>Security Group ID</label>

<input name="resource" placeholder="sg-xxxxxxxx" required>

<label>Execution Mode</label>

<select name="mode">
<option value="simulation">Simulation</option>
<option value="aws">Real AWS Remediation</option>
</select>

<button type="submit">Execute Security Group Playbook</button>

</form>

</div>

</section>


<section id="cloudformation">

<div class="card">

<h2>AWS CloudFormation</h2>

<p>
Generate the CloudFormation infrastructure template.
It creates an SNS topic, test resources, Lambda functions,
IAM permissions and EventBridge monitoring rules.
</p>

<a href="/cloudformation" class="button">
Download CloudFormation JSON
</a>

</div>

<div class="card">

<h3>Deploy AWS Stack</h3>

<p>
Deployment requires configured AWS credentials and appropriate permissions.
</p>

<form method="POST" action="/deploy">

<label>CloudFormation Stack Name</label>

<input name="stack_name"
value="cloud-security-incident-stack"
pattern="[a-zA-Z][a-zA-Z0-9-]{0,127}"
required>

<button type="submit">Deploy AWS Stack</button>

</form>

</div>

</section>


<section id="runbook">

<h2>NIST Incident Response Runbook</h2>

{% for name, phase in runbook.items() %}

<div class="card">

<h3>{{ loop.index }}. {{ name }}</h3>

<p>{{ phase.description }}</p>

{% for step in phase.steps %}

<div class="phase">
{{ loop.index }}. {{ step }}
</div>

{% endfor %}

</div>

{% endfor %}

</section>


<section id="manual">

<h2>Manual Intervention Guidelines</h2>

{% for item in manual %}

<div class="card">

<h3>{{ item.title }}</h3>

{% for step in item.steps %}

<div class="phase">
{{ loop.index }}. {{ step }}
</div>

{% endfor %}

</div>

{% endfor %}

</section>

</div>

<footer>

Cloud Security Incident Response Runbook

<br>

Python Flask | AWS CloudFormation | Lambda | SNS | EventBridge

</footer>

</body>
</html>
"""


# ==========================================================
# FLASK ROUTES
# ==========================================================

@app.route("/")
def dashboard():

    return render_template_string(
        HTML,
        incidents=INCIDENTS,
        alerts=ALERTS,
        runbook=RUNBOOK,
        manual=MANUAL_GUIDELINES
    )


# ==========================================================
# SIMULATE INCIDENT
# ==========================================================

@app.route("/simulate", methods=["POST"])
def simulate():

    incident_type = request.form.get("incident_type")

    incident = create_incident(incident_type)

    logger.info("Incident detected: %s", incident)

    return render_template_string(
        HTML,
        incidents=INCIDENTS,
        alerts=ALERTS,
        runbook=RUNBOOK,
        manual=MANUAL_GUIDELINES
    )


# ==========================================================
# S3 REMEDIATION ROUTE
# ==========================================================

@app.route("/remediate/s3", methods=["POST"])
def s3_remediation():

    bucket = request.form.get("resource", "").strip()

    mode = request.form.get("mode", "simulation")

    if not bucket:
        return "Bucket name is required.", 400

    try:

        result = remediate_s3_public_access(
            bucket,
            dry_run=(mode != "aws")
        )

        return jsonify(result)

    except Exception as error:

        logger.exception("S3 remediation failed")

        return jsonify({
            "status": "Failed",
            "error": str(error)
        }), 500


# ==========================================================
# SECURITY GROUP REMEDIATION ROUTE
# ==========================================================

@app.route("/remediate/sg", methods=["POST"])
def sg_remediation():

    group_id = request.form.get("resource", "").strip()

    mode = request.form.get("mode", "simulation")

    if not re_valid_security_group(group_id):
        return "Invalid security group ID.", 400

    try:

        result = remediate_security_group(
            group_id,
            dry_run=(mode != "aws")
        )

        return jsonify(result)

    except Exception as error:

        logger.exception("Security group remediation failed")

        return jsonify({
            "status": "Failed",
            "error": str(error)
        }), 500


def re_valid_security_group(group_id):

    import re

    return bool(re.fullmatch(r"sg-[0-9a-fA-F]{8,17}", group_id))


# ==========================================================
# DOWNLOAD CLOUDFORMATION TEMPLATE
# ==========================================================

@app.route("/cloudformation")
def cloudformation():

    template = generate_cloudformation()

    content = json.dumps(
        template,
        indent=4
    )

    return send_file(
        BytesIO(content.encode("utf-8")),
        mimetype="application/json",
        as_attachment=True,
        download_name="cloud-security-stack.json"
    )


# ==========================================================
# DEPLOY CLOUDFORMATION STACK
# ==========================================================

@app.route("/deploy", methods=["POST"])
def deploy():

    if boto3 is None:

        return jsonify({
            "status": "Failed",
            "message": "Install boto3 first."
        }), 500

    stack_name = request.form.get(
        "stack_name",
        "cloud-security-incident-stack"
    )

    try:

        cf = boto3.client(
            "cloudformation",
            region_name=AWS_REGION
        )

        template = generate_cloudformation()

        response = cf.create_stack(

            StackName=stack_name,

            TemplateBody=json.dumps(template),

            Capabilities=[
                "CAPABILITY_IAM"
            ],

            Tags=[
                {
                    "Key": "Project",
                    "Value": "CloudSecurityIncidentResponse"
                }
            ]

        )

        return jsonify({

            "status": "Deployment Started",

            "stack_name": stack_name,

            "stack_id": response["StackId"],

            "region": AWS_REGION,

            "message": (
                "Monitor deployment in AWS CloudFormation Console."
            )

        })

    except Exception as error:

        logger.exception("CloudFormation deployment failed")

        return jsonify({

            "status": "Deployment Failed",

            "error": str(error)

        }), 500


# ==========================================================
# AWS SNS TEST ALERT
# ==========================================================

@app.route("/test-alert", methods=["POST"])
def test_alert():

    if boto3 is None:
        return jsonify({
            "status": "Failed",
            "message": "Boto3 is not installed."
        }), 500

    topic_arn = request.form.get("topic_arn", "").strip()

    if not topic_arn.startswith("arn:aws:sns:"):
        return jsonify({
            "status": "Failed",
            "message": "Enter a valid SNS topic ARN."
        }), 400

    try:

        sns = boto3.client(
            "sns",
            region_name=AWS_REGION
        )

        response = sns.publish(

            TopicArn=topic_arn,

            Subject="Cloud Security Test Alert",

            Message=json.dumps({

                "alert": "Test Security Notification",

                "message": (
                    "Cloud Security Incident Response "
                    "monitoring system is working."
                ),

                "timestamp": datetime.now().isoformat()

            }, indent=4)

        )

        return jsonify({

            "status": "Alert Sent",

            "message_id": response["MessageId"]

        })

    except Exception as error:

        return jsonify({

            "status": "Alert Failed",

            "error": str(error)

        }), 500


# ==========================================================
# HEALTH CHECK
# ==========================================================

@app.route("/health")
def health():

    return jsonify({

        "application": "Cloud Security Incident Response",

        "status": "Running",

        "timestamp": datetime.now().isoformat(),

        "incidents": len(INCIDENTS),

        "alerts": len(ALERTS),

        "playbooks": 2,

        "response_phases": 5

    })


# ==========================================================
# APPLICATION ENTRY POINT
# ==========================================================

if __name__ == "__main__":

    print("=" * 60)

    print("CLOUD SECURITY INCIDENT RESPONSE RUNBOOK")

    print("=" * 60)

    print("Application: Starting")

    print("Mode: Local Simulation")

    print("Dashboard: http://127.0.0.1:5000")

    print("Health: http://127.0.0.1:5000/health")

    print("CloudFormation: http://127.0.0.1:5000/cloudformation")

    print("=" * 60)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )