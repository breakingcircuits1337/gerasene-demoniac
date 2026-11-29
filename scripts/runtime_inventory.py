"""Capture actual installed Python distribution inventory in a clean wheel venv."""
import argparse
import importlib.metadata as md
import json
from pathlib import Path
import re
import sys


def name_key(s):
    return re.sub(r"[-_.]+","-",s).lower()


def inventory():
    packages={}
    for d in md.distributions():
        name=name_key(d.metadata["Name"])
        version=d.version
        if (not re.fullmatch(r"[a-z0-9][a-z0-9-]*",name) or
                not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.!+_-]*",version) or name in packages):
            raise ValueError("unexpected or duplicate installed distribution")
        packages[name]=version
    if "gerasene-demoniac" not in packages:
        raise ValueError("project not installed")
    return dict(sorted(packages.items()))


def component(name,version,kind="library"):
    return {"type":kind,"name":name,"version":version,"purl":f"pkg:pypi/{name}@{version}"}


def main():
    p=argparse.ArgumentParser()
    p.add_argument("output",type=Path)
    a=p.parse_args()
    a.output.mkdir(exist_ok=False)
    packages=inventory()
    first=packages.pop("gerasene-demoniac")
    bom={"bomFormat":"CycloneDX","specVersion":"1.5","version":1,
         "metadata":{"component":component("gerasene-demoniac",first,"application")},
         "components":[component(k,v) for k,v in packages.items()]}
    (a.output/"runtime.cdx.json").write_text(json.dumps(bom,indent=2,sort_keys=True)+"\n")
    (a.output/"runtime-dependencies.txt").write_text("".join(f"{k}=={v}\n" for k,v in packages.items()))
    (a.output/"runtime-environment.json").write_text(json.dumps({"python":sys.version,
        "project_version":first,"installed_distributions":packages,
        "scope":"Installed Python distributions including venv tooling; not OS/native libraries or optional model image."},
        indent=2,sort_keys=True)+"\n")


if __name__=="__main__":
    main()
