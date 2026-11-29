"""Verify trusted build artifacts, not an arbitrary untrusted wheel installer."""
import argparse
import base64
import csv
from email.parser import BytesParser
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile
import zipfile

NAME = "gerasene_demoniac"
COMMANDS = {"gerasene-demoniac", "gerasene-guardian-demo", "gerasene-artex-export",
            "gerasene-cems", "gerasene-benchmark", "gerasene-dashboard"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def safe_names(names):
    require(len(names) == len(set(names)), "duplicate archive members")
    for n in names:
        p = PurePosixPath(n)
        require(not p.is_absolute() and ".." not in p.parts and "\\" not in n and
                not n.startswith("/") and not any(ord(c) < 32 for c in n), "unsafe archive path")


def verify_wheel(wheel, root, version):
    require(wheel.name == f"{NAME}-{version}-py3-none-any.whl", "unexpected wheel filename")
    prefix = f"{NAME}-{version}.dist-info/"
    data = f"{NAME}-{version}.data/data/share/gerasene-demoniac/"
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist()
        safe_names(names)
        require(all(not i.is_dir() and (i.external_attr >> 16) & 0o170000 in (0, 0o100000)
                    for i in z.infolist()), "unexpected archive member type")
        require(sum(i.file_size for i in z.infolist()) <= 64 << 20, "wheel size limit")
        for p in sorted((root/"src"/NAME).glob("*.py")):
            require(z.read(f"{NAME}/{p.name}") == p.read_bytes(), "wheel source mismatch")
        for folder, pattern in (("schemas","*.json"),("docs","*.md")):
            for p in sorted((root/folder).glob(pattern)):
                require(z.read(data+folder+"/"+p.name) == p.read_bytes(), "wheel documentation/schema mismatch")
        for name in ("README.md","SECURITY.md","CHANGELOG.md","CONTRIBUTING.md",
                     "BC_GERASENE_DEMONIAC_MASTER_BUILD_GUIDE.md"):
            require(z.read(data+name) == (root/name).read_bytes(), "wheel release document mismatch")
        meta = BytesParser().parsebytes(z.read(prefix+"METADATA"))
        require(meta["Name"] == "gerasene-demoniac" and meta["Version"] == version, "metadata mismatch")
        import configparser
        entries = configparser.ConfigParser()
        entries.read_string(z.read(prefix+"entry_points.txt").decode("utf-8"))
        require(set(entries["console_scripts"]) == COMMANDS, "entry point mismatch")
        record = list(csv.reader(io.StringIO(z.read(prefix+"RECORD").decode("utf-8"))))
        require(len(record) == len(names) and all(len(r)==3 for r in record)
                and {r[0] for r in record} == set(names), "invalid RECORD inventory")
        for name,digest,size in record:
            if name == prefix+"RECORD":
                require(digest == size == "", "invalid RECORD self entry")
                continue
            raw = z.read(name)
            expected = "sha256="+base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
            require(digest == expected and size == str(len(raw)), "wheel RECORD mismatch")
        require(not any("Griffin Project Banner" in n or n.endswith((".pt",".pth",".safetensors",".gguf")) for n in names),
                "unexpected model or invalid branding asset")
    return {"name":wheel.name,"sha256":sha(wheel),"members":len(names)}


def verify_sdist(path, root, version):
    require(path.name == f"{NAME}-{version}.tar.gz", "unexpected source archive filename")
    prefix = f"{NAME}-{version}/"
    with tarfile.open(path,"r:gz") as tar:
        members=tar.getmembers()
        names=[m.name for m in members]
        safe_names(names)
        require(all((m.isfile() or m.isdir()) and (m.name == prefix.rstrip("/") or m.name.startswith(prefix))
                    for m in members), "unexpected source archive member")
        require(sum(m.size for m in members) <= 64 << 20,"sdist size limit")
        required = [root/"pyproject.toml",root/"MANIFEST.in",root/"README.md",root/"SECURITY.md",
                    root/"CHANGELOG.md",root/"CONTRIBUTING.md",root/"BC_GERASENE_DEMONIAC_MASTER_BUILD_GUIDE.md",
                    root/"sandbox/Dockerfile",
                    root/"benchmarks/generate_tier0.py",root/"scripts/release_verify.py"]
        for folder, pattern in (("src","*.py"),("schemas","*.json"),("docs","*.md"),("tests","*.py"),("tests","*.go"),("scripts","*.py"),("sandbox","*.py")):
            required.extend(sorted((root/folder).rglob(pattern)))
        for file in required:
            item=tar.extractfile(prefix+file.relative_to(root).as_posix())
            require(item is not None and item.read()==file.read_bytes(),"source archive content mismatch")
        require(not any("Griffin Project Banner" in n or n.endswith((".pt",".pth",".safetensors",".gguf")) for n in names),
                "unexpected model or invalid branding asset")
    return {"name":path.name,"sha256":sha(path),"members":len(names)}


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--root",type=Path,required=True)
    p.add_argument("--wheel",type=Path,required=True)
    p.add_argument("--second-wheel",type=Path,required=True)
    p.add_argument("--sdist",type=Path,required=True)
    p.add_argument("--sdist-wheel",type=Path,required=True)
    p.add_argument("--version",required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    first=verify_wheel(a.wheel,a.root,a.version)
    second=verify_wheel(a.second_wheel,a.root,a.version)
    require(first==second,"independent wheel builds differ")
    report={"version":a.version,"wheel":first,"second_wheel":second,
            "wheel_byte_reproducible_same_environment":True,
            "sdist":verify_sdist(a.sdist,a.root,a.version),
            "sdist_wheel":verify_wheel(a.sdist_wheel,a.root,a.version),
            "limitations":["Same runner/toolchain and source epoch; not independent cross-platform reproducibility.",
                           "Source archive byte reproducibility not claimed. No signature or publication."]}
    with a.output.open("x") as stream:
        json.dump(report,stream,sort_keys=True,indent=2)
        stream.write("\n")


if __name__=="__main__":
    main()
