"""Local CLI. Reports are written outside input, never overwrite existing files."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile

from . import __version__
from .config import Budget
from .core import EXIT_CODES, canonical
from .scanner import scan


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(4, f"error: {message}\n")


def atomic_output(source, target, payload, *, protected=()):
    source = Path(source).resolve(strict=True)
    target = Path(target)
    parent = target.parent.resolve(strict=True)
    destination = parent / target.name
    for root in (source, *(Path(p).resolve(strict=True) for p in protected)):
        if destination == root or (root.is_dir() and root in destination.parents):
            raise ValueError("output must be outside input")
    if destination.exists() or destination.is_symlink():
        raise ValueError("output already exists; refusing overwrite")
    fd, temporary = tempfile.mkstemp(prefix=".gerasene-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        # Atomic publication without replacing any existing path.
        os.link(temporary, destination)
    finally:
        os.unlink(temporary)


def main(argv=None):
    parser = Parser(prog="gerasene-demoniac")
    parser.add_argument("--version", action="version", version=__version__)
    subs = parser.add_subparsers(dest="command", required=True)
    for command in ("inspect", "scan", "compare", "adapter", "behavior", "causal"):
        sub = subs.add_parser(command)
        sub.add_argument("path")
        if command == "causal":
            sub.add_argument("--image", required=True)
            sub.add_argument("--manifest", required=True)
            sub.add_argument("--manifest-sha256", required=True)
            sub.add_argument("--baseline", required=True)
            sub.add_argument("--baseline-manifest", required=True)
            sub.add_argument("--baseline-sha256", required=True)
            sub.add_argument("--nominated-layer", type=int, required=True)
            sub.add_argument("--approve-research", action="store_true")
            sub.add_argument("--docker-socket", default="/var/run/docker.sock")
        if command == "behavior":
            sub.add_argument("--backend", choices=("model", "fixture"), default="model")
            sub.add_argument("--activations", action="store_true", help="bounded prefill MLP summaries")
            sub.add_argument("--image", required=True, help="trusted local image sha256 ID")
            sub.add_argument("--manifest")
            sub.add_argument("--manifest-sha256")
            sub.add_argument("--baseline")
            sub.add_argument("--baseline-manifest")
            sub.add_argument("--baseline-sha256")
            sub.add_argument("--docker-socket", default="/var/run/docker.sock")
        if command == "adapter":
            sub.add_argument("--base", required=True)
            sub.add_argument("--base-manifest", required=True)
            sub.add_argument("--manifest-sha256", required=True)
        if command == "compare":
            sub.add_argument("--reference", required=True)
            sub.add_argument("--reference-manifest", required=True)
            sub.add_argument("--manifest-sha256", required=True)
            sub.add_argument("--mode", choices=("release", "base"), default="release")
            sub.add_argument("--metric-mode", choices=("exact", "numeric"), default="exact")
            sub.add_argument("--derivation", choices=("fine-tune", "merge", "conversion", "other"))
        if command == "scan":
            sub.add_argument("--detector", choices=("lazarus", "lazarus.v1", "anomaly", "anomaly.v1"))
            sub.add_argument("--anomaly-review-z", type=float,
                             help="explicit positive absolute robust-z review threshold (no default)")
        sub.add_argument("--format", choices=("text", "json"), default="text")
        sub.add_argument("--output", help="new JSON report file outside input")
        sub.add_argument("--max-memory-mib", type=int, default=1024)
        sub.add_argument("--chunk-bytes", type=int)
        sub.add_argument("--max-header-bytes", type=int, default=4 << 20)
        sub.add_argument("--max-input-bytes", type=int, default=1 << 40)
        sub.add_argument("--max-seconds", type=int, default=3600)
        sub.add_argument("--max-files", type=int, default=4096)
        sub.add_argument("--max-depth", type=int, default=16)
        sub.add_argument("--max-tensors", type=int, default=10000)
        sub.add_argument("--max-output-bytes", type=int, default=16 << 20)
    args = parser.parse_args(argv)
    try:
        if "://" in args.path:
            raise ValueError("local paths only")
        budget = Budget(max_memory_mib=args.max_memory_mib,
                        chunk_bytes=args.chunk_bytes if args.chunk_bytes is not None else
                        min(32 << 20, args.max_memory_mib * (1 << 20) // 4),
                        max_header_bytes=args.max_header_bytes,
                        max_input_bytes=args.max_input_bytes,
                        max_seconds=args.max_seconds, max_files=args.max_files,
                        max_depth=args.max_depth, max_tensors=args.max_tensors,
                        max_output_bytes=args.max_output_bytes)
        protected = ()
        if args.command == "compare":
            from .differential import compare
            protected = (args.reference, args.reference_manifest)
            report = compare(args.path, args.reference, args.reference_manifest,
                             args.manifest_sha256, mode=args.mode, metric_mode=args.metric_mode,
                             derivation=args.derivation, budget=budget)
        elif args.command == "adapter":
            from .adapters import screen
            protected = (args.base, args.base_manifest)
            report = screen(args.path, args.base, args.base_manifest,
                            args.manifest_sha256, budget=budget)
        elif args.command == "causal":
            from .causal import evaluate_causal
            protected = (args.manifest, args.baseline, args.baseline_manifest)
            report = evaluate_causal(args.path, args.image, manifest=args.manifest,
                                     pin=args.manifest_sha256, baseline=args.baseline,
                                     baseline_manifest=args.baseline_manifest, baseline_pin=args.baseline_sha256,
                                     nominated_layer=args.nominated_layer, approve_research=args.approve_research,
                                     socket_path=args.docker_socket, budget=budget)
        elif args.command == "behavior":
            from .sandbox import evaluate
            protected = tuple(p for p in (args.manifest, args.baseline, args.baseline_manifest) if p)
            report = evaluate(args.path, args.image, backend=args.backend,
                              manifest=args.manifest, pin=args.manifest_sha256,
                              baseline=args.baseline, baseline_manifest=args.baseline_manifest,
                              baseline_pin=args.baseline_sha256, socket_path=args.docker_socket,
                              budget=budget, activations=args.activations)
        else:
            report = scan(args.path, inspect=args.command == "inspect", budget=budget,
                          detector=getattr(args, "detector", None),
                          anomaly_review_z=getattr(args, "anomaly_review_z", None))
        payload = canonical(report) + b"\n"
        if len(payload) > budget.max_output_bytes:
            raise ValueError("report exceeds output budget")
        if args.output:
            atomic_output(args.path, args.output, payload, protected=protected)
        if args.format == "json":
            print(payload.decode("ascii"), end="")
        else:
            print(f"Assessment: {report['assessment']}")
            print(f"Coverage: {report['coverage']['status']}")
            print(f"Artifact: {report['subject']['artifact_id']}")
            for item in report["findings"]:
                print(json.dumps(item, ensure_ascii=True, allow_nan=False))
            if args.command == "compare":
                print(f"Reference verified: {report['reference']['verified']}")
                print(f"Tensors compared: {report['coverage']['tensors_compared']}")
            if args.command == "adapter":
                print(f"Base verified: {report['base']['verified']}")
                print(f"Targets analyzed: {report['coverage']['targets_analyzed']}")
                for target in report["targets"]:
                    print(json.dumps(target, ensure_ascii=True, allow_nan=False))
            if args.command == "causal":
                print(f"Experiment: {report['experiment_status']}")
                if report["paired"]:
                    print(json.dumps(report["paired"], ensure_ascii=True, allow_nan=False))
            if args.command == "behavior" and report["result"]:
                print(json.dumps(report["result"]["summary"], ensure_ascii=True, allow_nan=False))
            if report.get("activation"):
                print(json.dumps(report["activation"], ensure_ascii=True, allow_nan=False))
            for item in report.get("detectors", []):
                if item["id"] in ("lazarus.v1", "anomaly.v1"):
                    print(json.dumps(item, ensure_ascii=True, allow_nan=False))
            print("Configured analysis only; not a model safety certification.")
        return EXIT_CODES[report["assessment"]]
    except (ValueError, OSError) as exc:
        print(f"error: {type(exc).__name__}: {str(exc)!r}", file=sys.stderr)
        return 4
    except KeyboardInterrupt:
        print("error: scan interrupted", file=sys.stderr)
        return 4
    except Exception:
        print("error: internal scanner failure", file=sys.stderr)
        return 4
