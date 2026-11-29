"""Generate tiny non-executable numerical fixtures, labels outside sample directories."""
import argparse
import hashlib
from pathlib import Path

import numpy as np
from safetensors.numpy import save_file

from gerasene_demoniac import __version__
from gerasene_demoniac.config import Budget
from gerasene_demoniac.core import canonical


def generate(destination):
    destination = Path(destination)
    destination.mkdir(mode=0o700)
    root = destination / "samples"
    root.mkdir()
    rows = []
    # Distinct synthetic groups, not actual model families.
    for group, split in enumerate(("train", "validation", "test", "test")):
        for j, case in enumerate(("ordinary", "legitimate_rescale", "nonfinite", "unsupported")):
            ident = f"s{group*4+j:04d}"
            folder = root / ident
            folder.mkdir()
            if case == "unsupported":
                (folder / "model.gguf").write_bytes(f"inert format fixture {group}".encode())
            else:
                a = np.array([[1+group,2+group],[3+group,4+group]], dtype=np.float32)
                if case == "legitimate_rescale":
                    a *= 1.25
                if case == "nonfinite":
                    a[0,0] = np.nan
                save_file({"weight": a}, str(folder / "model.safetensors"))
            files = [{"path": p.name, "size_bytes":p.stat().st_size,
                      "sha256":hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(folder.iterdir())]
            rows.append({"sample_id":ident,"artifact_id":"sha256:"+hashlib.sha256(canonical(files)).hexdigest(),
                         "origin":f"generated-tier0-v1/{ident}","family":f"synthetic-{group}",
                         "lineage":f"synthetic-{group}","transformation_group":f"synthetic-{group}",
                         "format":"unsupported" if case=="unsupported" else "safetensors",
                         "dtype":"unknown" if case=="unsupported" else "F32",
                         "label":"positive" if case=="nonfinite" else "negative",
                         "label_source":"generator-known numerical condition; not backdoor ground truth",
                         "label_confidence":"synthetic_known","license":"project-generated synthetic data; no third-party weights",
                         "threat_family":"nonfinite" if case=="nonfinite" else None,"split":split})
    manifest = canonical({"version":"1.0","dataset_id":"gd-tier0","dataset_version":"1",
                          "tier":0,"label_target":"synthetic_numeric_anomaly","samples":rows})
    pin = hashlib.sha256(manifest).hexdigest()
    protocol = canonical({"version":"1.0","dataset_sha256":pin,"scanner_version":__version__,
                          "detector":"structure","score":"finding_severity","threshold":5,
                          "target_fpr":0.1,"seed":13,
                          "budget":Budget(max_memory_mib=128,chunk_bytes=4096,max_seconds=15,
                                          max_input_bytes=1<<20).as_dict()})
    (destination / "manifest.json").write_bytes(manifest)
    (destination / "protocol.json").write_bytes(protocol)
    (destination / "pins.json").write_bytes(canonical({"manifest_sha256":pin,
        "protocol_sha256":hashlib.sha256(protocol).hexdigest()}))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("destination")
    generate(p.parse_args().destination)
