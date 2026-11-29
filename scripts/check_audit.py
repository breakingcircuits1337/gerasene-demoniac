"""Fail on skipped, missing, extra or vulnerable audited dependencies."""
import argparse
import json
from pathlib import Path
from runtime_inventory import name_key


def verify(requirements, result):
    expected={}
    for line in requirements.splitlines():
        name,version=line.split("==",1)
        if name_key(name) in expected:
            raise ValueError("duplicate pinned dependency")
        expected[name_key(name)]=version
    rows=result["dependencies"]
    actual={}
    for row in rows:
        name=name_key(row["name"])
        if name in actual or "skip_reason" in row or "version" not in row or not isinstance(row.get("vulns"),list):
            raise ValueError("missing, skipped or duplicate audit coverage")
        if row["vulns"]:
            raise ValueError("known dependency vulnerabilities require review and remediation")
        actual[name]=row["version"]
    if actual!=expected:
        raise ValueError("audit inventory does not match installed dependency pins")


def main():
    p=argparse.ArgumentParser()
    p.add_argument("requirements",type=Path)
    p.add_argument("report",type=Path)
    a=p.parse_args()
    verify(a.requirements.read_text(),json.loads(a.report.read_text()))
    print("All inventoried dependency versions audited; no known vulnerabilities reported by this audit.")


if __name__=="__main__":
    main()
