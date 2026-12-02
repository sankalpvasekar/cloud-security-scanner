"""Read-only collection from a live AWS account."""
from datetime import datetime, timezone


def collect():
    import boto3
    from botocore.exceptions import ClientError

    s3, ec2, iam = boto3.client("s3"), boto3.client("ec2"), boto3.client("iam")
    inv = {"s3_buckets": [], "security_groups": [], "iam_users": []}

    def optional(call, missing_code):
        try:
            return call()
        except ClientError as e:
            if e.response["Error"]["Code"] == missing_code:
                return None
            raise  # never report permission errors as findings

    for b in s3.list_buckets()["Buckets"]:
        name = b["Name"]
        pab = optional(lambda: s3.get_public_access_block(Bucket=name),
                       "NoSuchPublicAccessBlockConfiguration")
        enc = optional(lambda: s3.get_bucket_encryption(Bucket=name),
                       "ServerSideEncryptionConfigurationNotFoundError")
        inv["s3_buckets"].append({
            "name": name,
            "block_public_access": bool(pab) and all(pab["PublicAccessBlockConfiguration"].values()),
            "encrypted": enc is not None})

    for page in ec2.get_paginator("describe_security_groups").paginate():
        for g in page["SecurityGroups"]:
            rules = []
            for p in g["IpPermissions"]:
                if p["IpProtocol"] not in ("tcp", "-1"):
                    continue
                cidrs = [x["CidrIp"] for x in p.get("IpRanges", [])]
                cidrs += [x["CidrIpv6"] for x in p.get("Ipv6Ranges", [])]
                rules += [{"cidr": c, "from_port": p.get("FromPort", 0),
                           "to_port": p.get("ToPort", 65535)} for c in cidrs]
            inv["security_groups"].append({"id": g["GroupId"], "ingress": rules})

    now = datetime.now(timezone.utc)
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            name = u["UserName"]
            login = optional(lambda: iam.get_login_profile(UserName=name), "NoSuchEntity")
            keys = iam.list_access_keys(UserName=name)["AccessKeyMetadata"]
            inv["iam_users"].append({
                "name": name,
                "console_access": login is not None,
                "mfa": bool(iam.list_mfa_devices(UserName=name)["MFADevices"]),
                "access_key_ages": [(now - k["CreateDate"]).days
                                    for k in keys if k["Status"] == "Active"]})
    return inv
