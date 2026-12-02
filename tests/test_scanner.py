from main import scan
from scanner.report import score, to_html


def group(cidr, port):
    return {"security_groups": [{"id": "sg", "ingress": [
        {"cidr": cidr, "from_port": port, "to_port": port}]}]}


def test_open_ssh_is_critical():
    assert scan(group("0.0.0.0/0", 22))[0]["severity"] == "CRITICAL"


def test_private_ssh_and_public_https_pass():
    assert scan(group("10.0.0.0/8", 22)) == []
    assert scan(group("0.0.0.0/0", 443)) == []


def test_mfa_missing():
    inv = {"iam_users": [{"name": "a", "console_access": True, "mfa": False}]}
    assert scan(inv)[0]["rule"] == "IAM-001"


def test_score_and_escaping():
    assert score([]) == 100
    f = {"severity": "HIGH", "rule": "x", "resource": "<script>", "issue": "i", "fix": "f"}
    assert "<script>" not in to_html([f])
