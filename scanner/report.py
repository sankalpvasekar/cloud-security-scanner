from html import escape

WEIGHTS = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 5}


def score(findings):
    return max(0, 100 - sum(WEIGHTS[f["severity"]] for f in findings))


def to_html(findings):
    cols = ["severity", "rule", "resource", "issue", "fix"]
    head = "".join(f"<th>{c.title()}</th>" for c in cols)
    rows = "".join("<tr>" + "".join(f"<td>{escape(str(f[c]))}</td>" for c in cols) + "</tr>"
                   for f in findings)
    return ("<!doctype html><meta charset='utf-8'><title>Security Report</title>"
            "<style>body{font-family:sans-serif;margin:2em}table{border-collapse:collapse}"
            "td,th{border:1px solid #ccc;padding:8px}</style>"
            f"<h1>Cloud Security Report</h1><p>Score: {score(findings)}/100</p>"
            f"<table><tr>{head}</tr>{rows}</table>")
