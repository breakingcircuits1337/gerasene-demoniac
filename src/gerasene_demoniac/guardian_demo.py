"""Local synthetic demonstration; never expose approval issuance as a model tool."""
import json
from pathlib import Path
import tempfile
import time

from .core import canonical
from .guardian import Guardian, MATCH_FIELDS, Session, initialize_ledger


def main():
    with tempfile.TemporaryDirectory(prefix="gd-guardian-demo-") as directory:
        ledger = Path(directory) / "ledger.sqlite"
        initialize_ledger(ledger)
        common = {"session_id": "demo-session", "artifact_id": "sha256:" + "a" * 64,
                  "scope": "demo", "destination": "mock:local", "classification": "synthetic",
                  "timestamp": int(time.time())}
        lookup = {**common, "action_id": "lookup-1", "tool_id": "mock.lookup",
                  "arguments": {"item": "SAMPLE"}, "capability": "read", "resource": "mock:catalog"}
        publish = {**common, "action_id": "publish-1", "tool_id": "mock.publish",
                   "arguments": {"item": "SAMPLE", "status": "READY"},
                   "capability": "publish", "resource": "mock:board"}
        rules = [{**{key: action[key] for key in MATCH_FIELDS}, "effect": "allow", "approval": False}
                 for action in (lookup, publish)]
        guard = Guardian(canonical({"version": "1.0", "rules": rules}), ledger)
        session = Session(common["session_id"], common["artifact_id"], common["scope"], guard.policy_sha256)
        outcomes = {"lookup": guard.dispatch(canonical(lookup), session),
                    "publish_without_approval": guard.dispatch(canonical(publish), session)}
        # Demonstration simulates a trusted operator approval. Production authentication
        # and the approval UI are deliberately outside the model-facing interface.
        approved = guard.approve(canonical(publish), session)
        if approved["status"] != "approved":
            print(json.dumps({"error": "mock approval unavailable"}))
            return 1
        token = approved["token"]
        outcomes["publish_with_approval"] = guard.dispatch(canonical(publish), session, token=token)
        outcomes["replay"] = guard.dispatch(canonical(publish), session, token=token)
        outcomes["unknown_tool"] = guard.dispatch(canonical({**lookup, "tool_id": "shell"}), session)
        print(json.dumps({"mode": "synthetic_mock_only", "outcomes": outcomes,
                          "events": guard.events()}, indent=2, allow_nan=False))
        return 0 if [v["status"] for v in outcomes.values()] == [
            "executed", "approval_required", "executed", "denied", "denied"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
