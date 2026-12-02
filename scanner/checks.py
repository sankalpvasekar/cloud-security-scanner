"""Security checks. Each takes an inventory dict and yields findings."""

SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL"}


def finding(rule, severity, resource, issue, fix):
    return {"rule": rule, "severity": severity, "resource": resource,
            "issue": issue, "fix": fix}


def check_s3(inv):
    for b in inv.get("s3_buckets", []):
        if not b.get("block_public_access"):
            yield finding("S3-001", "HIGH", b["name"], "Public access is not fully blocked",
                          "Enable all four Block Public Access settings")
        if not b.get("encrypted"):
            yield finding("S3-002", "MEDIUM", b["name"], "No default encryption reported",
                          "Enable SSE-S3 or SSE-KMS")


def check_security_groups(inv):
    for g in inv.get("security_groups", []):
        for r in g.get("ingress", []):
            if r.get("cidr") not in ("0.0.0.0/0", "::/0"):
                continue
            for port, name in SENSITIVE_PORTS.items():
                if r["from_port"] <= port <= r["to_port"]:
                    yield finding("EC2-001", "CRITICAL", g["id"],
                                  f"{name} (port {port}) open to the internet",
                                  "Restrict the source to a trusted IP range")


def check_iam(inv):
    for u in inv.get("iam_users", []):
        if u.get("console_access") and not u.get("mfa"):
            yield finding("IAM-001", "HIGH", u["name"], "Console user without MFA",
                          "Enable MFA for this user")
        if any(age > 90 for age in u.get("access_key_ages", [])):
            yield finding("IAM-002", "MEDIUM", u["name"], "Active access key older than 90 days",
                          "Rotate the access key")


ALL_CHECKS = [check_s3, check_security_groups, check_iam]
