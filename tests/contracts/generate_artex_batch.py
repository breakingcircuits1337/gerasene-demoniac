"""Generate synthetic contract fixtures using the actual exporter, no credentials."""
import sys
import tempfile
from pathlib import Path

import numpy as np
from safetensors.numpy import save_file

from gerasene_demoniac.artex import artex_projection, export_events
from gerasene_demoniac.core import canonical
from gerasene_demoniac.scanner import scan


def main():
    with tempfile.TemporaryDirectory() as tmp:
        model = Path(tmp)
        save_file({"weight": np.ones((2, 2), dtype=np.float32)}, str(model / "model.safetensors"))
        (model / "opaque.pt").write_bytes(b"inert fixture")
        raw = canonical(scan(model))
        events = export_events(raw, "report", "a"*64, observed_at=1700000000)
    guardian = [{"seq": 1, "timestamp": 1700000000, "kind": "denied", "reason": "replay",
                 "action_sha256": "1"*64, "session_sha256": "2"*64, "policy_sha256": "3"*64}]
    trust = [{"seq": 1, "timestamp": 1700000000, "source_hash": "4"*64,
              "artifact": "sha256:" + "5"*64, "decision_digest": "6"*64,
              "operation": "quarantine", "outcome": "quarantined"}]
    events += export_events(canonical(guardian), "guardian", "b"*64)
    events += export_events(canonical(trust), "trust", "c"*64)
    Path(sys.argv[1]).write_bytes(canonical({"source": "generic",
                                             "events": [artex_projection(e) for e in events]}))


if __name__ == "__main__":
    main()
