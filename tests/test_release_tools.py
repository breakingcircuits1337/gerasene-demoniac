"""Release tooling rejects inconsistent archive and advisory inventory evidence."""
import json
from pathlib import Path
import runpy
import subprocess
import sys

import pytest

ROOT=Path(__file__).parents[1]


def test_archive_paths_and_hash(tmp_path):
    m=runpy.run_path(str(ROOT/"scripts/release_verify.py"))
    m["safe_names"](["src/module.py","docs/readme.md"])
    for names in (["../escape"],["/absolute"],["a\\b"],["a","a"],["a\n"]):
        with pytest.raises(ValueError):
            m["safe_names"](names)
    f=tmp_path/"abc"
    f.write_bytes(b"abc")
    assert m["sha"](f)=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_inventory_component():
    m=runpy.run_path(str(ROOT/"scripts/runtime_inventory.py"))
    assert m["name_key"]("Example_Package.Name")=="example-package-name"
    assert m["component"]("numpy","2.2.6")=={
        "type":"library","name":"numpy","version":"2.2.6","purl":"pkg:pypi/numpy@2.2.6"}


@pytest.mark.parametrize("mode",["clean","vulnerable","missing","extra","skip","duplicate","wrong_version"])
def test_audit_completeness(tmp_path,mode):
    pins=tmp_path/"pins.txt"
    pins.write_text("numpy==2.2.6\n")
    row={"name":"numpy","version":"2.2.6","vulns":[]}
    rows=[row]
    if mode=="vulnerable":
        row["vulns"]=[{"id":"SYNTHETIC-TEST"}]
    elif mode=="missing":
        rows=[]
    elif mode=="extra":
        rows.append({"name":"other","version":"1","vulns":[]})
    elif mode=="skip":
        row["skip_reason"]="fixture"
    elif mode=="duplicate":
        rows.append(dict(row))
    elif mode=="wrong_version":
        row["version"]="2.2.5"
    report=tmp_path/"audit.json"
    report.write_text(json.dumps({"dependencies":rows}))
    result=subprocess.run([sys.executable,str(ROOT/"scripts/check_audit.py"),str(pins),str(report)],
                          capture_output=True,timeout=15)
    assert (result.returncode==0)==(mode=="clean")
