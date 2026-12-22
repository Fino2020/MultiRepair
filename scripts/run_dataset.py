#!/usr/bin/env python3
"""Run MultiRepair end-to-end on every vulnerability shipped in the LoopRepair image.

The script is meant to be executed on the Linux/WSL host that owns the Docker
daemon.  Every vulnerability runs in its own throw-away container so ``/data``
stays pristine (matching the backup/restore convention from LoopRepair, but
without serialising the whole dataset).

Examples
--------
    python3 scripts/run_dataset.py --workers 2 --resume
    python3 scripts/run_dataset.py --only libjpeg/CVE-2017-15232 --fresh
    python3 scripts/run_dataset.py --list
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_IMAGE = os.environ.get("MR_IMAGE", "fino2020/looprepair:v1.0")
MINICONDA_URL = "https://repo.anaconda.com/miniconda/Miniconda3-py311_24.1.2-0-Linux-x86_64.sh"
MINICONDA_INSTALLER = "Miniconda3-py311_24.1.2-0-Linux-x86_64.sh"
# ``run_one`` holds this lock while calling ``save_summary`` which also takes
# it; a plain Lock deadlocked every worker thread after the first completion.
SUMMARY_LOCK = threading.RLock()
TZ = timezone(timedelta(hours=8))


def now() -> str:
    return datetime.now(TZ).isoformat(timespec="seconds")


def run(cmd: List[str], *, timeout: Optional[float] = None, check: bool = True,
        env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=timeout, env=env)
    if check and proc.returncode != 0:
        raise RuntimeError("command failed (%s): %s\n%s" % (
            proc.returncode, " ".join(shlex.quote(c) for c in cmd), proc.stdout[-3000:]))
    return proc


def discover(image: str) -> List[Tuple[str, str]]:
    out = run([
        "docker", "run", "--rm", "--entrypoint", "/bin/bash", image, "-c",
        "find /data/vulnloc -mindepth 3 -maxdepth 3 -name bug.json | sort",
    ]).stdout
    items: List[Tuple[str, str]] = []
    for line in out.splitlines():
        parts = line.strip().split("/")
        if len(parts) == 6 and parts[5] == "bug.json":
            items.append((parts[3], parts[4]))
    if not items:
        raise RuntimeError("no /data/vulnloc/<project>/<vuln>/bug.json found in " + image)
    return items


def slug(project: str, vuln: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{project}__{vuln}")


def ensure_conda(conda: Path, image: str, proxy: str, fresh: bool = False) -> Path:
    python = conda / "bin" / "python"
    if python.exists() and not fresh:
        return python
    if fresh and conda.exists():
        shutil.rmtree(conda)
    cache = Path.home() / ".cache" / "multirepair-validation"
    cache.mkdir(parents=True, exist_ok=True)
    installer = cache / MINICONDA_INSTALLER
    if not installer.exists():
        print(f"[setup] downloading Miniconda -> {installer}", flush=True)
        env = dict(os.environ)
        env.setdefault("HTTPS_PROXY", proxy)
        env.setdefault("https_proxy", proxy)
        run(["curl", "-fL", "-o", str(installer), MINICONDA_URL], timeout=900, env=env)
    conda.mkdir(parents=True, exist_ok=True)
    print(f"[setup] installing Conda + requirements into {conda}", flush=True)
    script = (
        "bash /tmp/miniconda.sh -b -p /opt/miniconda3 && "
        "env -u PYTHONPATH /opt/miniconda3/bin/pip install --no-input -r /repo/requirements.txt && "
        "/opt/miniconda3/bin/python -c 'import openai,attrs,loguru,json_repair,tree_sitter,tqdm'"
    )
    run([
        "docker", "run", "--rm", "--network", "host", "--entrypoint", "/bin/bash",
        "-e", f"HTTP_PROXY={proxy}", "-e", f"HTTPS_PROXY={proxy}",
        "-e", "NO_PROXY=localhost,127.0.0.1", "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-v", f"{conda}:/opt/miniconda3",
        "-v", f"{installer}:/tmp/miniconda.sh:ro",
        "-v", f"{ROOT}:/repo:ro",
        image, "-c", script,
    ], timeout=1800)
    if not python.exists():
        raise RuntimeError("Conda bootstrap did not produce " + str(python))
    return python


def parse_artifacts(results_dir: Path, project: str, vuln: str) -> Dict[str, Any]:
    base = results_dir / project / vuln
    info: Dict[str, Any] = {}
    core_path = base / "core_report.json"
    report_path = base / "report.json"
    if core_path.is_file():
        try:
            core = json.loads(core_path.read_text(encoding="utf-8"))
            info["core_success"] = bool(core.get("success"))
            info["stopped_reason"] = core.get("stopped_reason")
            info["llm_calls"] = core.get("llm_calls")
            info["candidates_tried"] = core.get("candidates_tried")
            info["rounds"] = len(core.get("rounds") or [])
            info["negatives"] = len(core.get("negatives") or [])
            patch = core.get("patch") or {}
            info["patch_id"] = patch.get("id") if isinstance(patch, dict) else None
            info["patch_location"] = patch.get("location") if isinstance(patch, dict) else None
        except Exception as exc:
            info["core_parse_error"] = str(exc)
    if report_path.is_file():
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
            info["report_duration"] = report.get("duration_seconds")
            info["report_error"] = report.get("error")
            analysis = report.get("analysis") or {}
            generation = report.get("generation") or {}
            info["analysis_duration"] = analysis.get("duration_seconds")
            info["generation_duration"] = generation.get("duration_seconds")
        except Exception as exc:
            info["report_parse_error"] = str(exc)
    info["has_candidates"] = (base / "candidates.json").is_file()
    patches_dir = base / "patches"
    info["patch_files"] = sorted(p.name for p in patches_dir.glob("*")) if patches_dir.is_dir() else []
    return info


def classify(info: Dict[str, Any], timed_out: bool, exit_code: Optional[int]) -> str:
    if timed_out:
        return "timeout"
    if info.get("core_success") is True:
        return "repaired"
    if "core_success" in info:
        return "unrepaired"
    if info.get("report_error"):
        return "scenario_error"
    if exit_code not in (0, None):
        return "crashed"
    return "incomplete"


def save_summary(summary_path: Path, manifest: Dict[str, Any], entries: Dict[str, Dict[str, Any]]) -> None:
    with SUMMARY_LOCK:
        counts: Dict[str, int] = {}
        for entry in entries.values():
            counts[entry["status"]] = counts.get(entry["status"], 0) + 1
        payload = {
            "manifest": manifest,
            "updated_at": now(),
            "counts": counts,
            "total": len(entries),
            "results": [entries[k] for k in sorted(entries)],
        }
        tmp = summary_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, summary_path)


def run_one(index: int, project: str, vuln: str, args, manifest: Dict[str, Any],
            summary_path: Path, entries: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    started = time.time()
    cname = f"mrval_{index:02d}_{slug(project, vuln)}"[:120]
    log_dir = args.logs / project / vuln
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "orchestrator.log"
    res_dir = args.results / project / vuln
    if args.fresh and res_dir.exists():
        shutil.rmtree(res_dir)
    if args.fresh and log_file.exists():
        log_file.unlink()
    run(["docker", "rm", "-f", cname], check=False)
    entry: Dict[str, Any] = {
        "project": project, "vuln": vuln, "container": cname,
        "started_at": now(), "log": str(log_file),
    }
    timed_out = False
    exit_code: Optional[int] = None
    infra_error: Optional[str] = None
    try:
        run([
            "docker", "run", "-d", "--name", cname, "--network", "host",
            "--entrypoint", "/bin/bash",
            "-e", f"HTTP_PROXY={args.proxy}", "-e", f"HTTPS_PROXY={args.proxy}",
            # Direct access for the model endpoint even if the HTTP proxy is down.
            "-e", "NO_PROXY=localhost,127.0.0.1,opencode.ai,.opencode.ai",
            "-e", "no_proxy=localhost,127.0.0.1,opencode.ai,.opencode.ai",
            "-e", "PYTHONDONTWRITEBYTECODE=1",
            "-e", "MULTIREPAIR_LOCK_DIR=/results",
            "-e", f"MULTIREPAIR_ANALYSIS_CONCURRENCY={args.analysis_concurrency}",
            "-v", f"{ROOT}:/repo", "-v", f"{args.results}:/results",
            "-v", f"{args.logs}:/logs", "-v", f"{args.conda}:/opt/miniconda3",
            args.image, "-c", "sleep infinity",
        ], timeout=120)
        bug_json = f"/data/vulnloc/{project}/{vuln}/bug.json"
        cli_parts = [
            "env", "-u", "PYTHONPATH",
            "/opt/miniconda3/bin/python", "-m", "multirepair", "repair",
            "--Component1", args.component1, "--Component2", args.component2,
            "--time-limit-minutes-validation", str(args.validation_minutes),
            "--time-limit-seconds-test", str(args.test_seconds),
            "--patch-limit", str(args.patch_limit),
            bug_json, "--no-fuzzing",
        ]
        if not args.no_stop_early:
            cli_parts.append("--stop-early")
        if args.max_iterations > 0:
            cli_parts += ["--max-iterations", str(args.max_iterations)]
        if args.extra_args:
            cli_parts += shlex.split(args.extra_args)
        command = " ".join(shlex.quote(x) for x in cli_parts)
        inner = (
            f"cd /repo/src && {command} > /logs/{project}/{vuln}/orchestrator.log 2>&1; "
            "echo EXIT_CODE=$? >> /logs/" + project + "/" + vuln + "/orchestrator.log"
        )
        proc_cmd = ["docker", "exec", cname, "bash", "-lc", inner]
        try:
            proc = subprocess.run(proc_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, timeout=args.job_timeout)
            exit_code = proc.returncode
            # The real CLI exit status is recorded at the tail of the log; bash
            # itself returns 0 because of the final ``echo``.
            try:
                tail = log_file.read_text(encoding="utf-8", errors="replace")[-4000:]
                matches = re.findall(r"EXIT_CODE=(\d+)", tail)
                if matches:
                    exit_code = int(matches[-1])
            except OSError:
                pass
        except subprocess.TimeoutExpired:
            timed_out = True
            run(["docker", "kill", cname], check=False)
            with open(log_file, "a", encoding="utf-8") as fh:
                fh.write(f"\n[runner] timed out after {args.job_timeout}s\n")
        # Collect artifacts from the (still existing) container.
        copy_script = f"""
set +e
src=/data/vulnloc/{project}/{vuln}
dst=/results/{project}/{vuln}
mkdir -p "$dst/analysis"
for f in report.json core_report.json candidates.json; do
  [ -f "$src/$f" ] && cp -f "$src/$f" "$dst/$f"
done
for d in analysis patches core_artifacts analysis_history; do
  if [ -d "$src/$d" ]; then rm -rf "$dst/$d"; cp -a "$src/$d" "$dst/$d"; fi
done
rm -f "$dst/analysis/"*.tmp 2>/dev/null
exit 0
"""
        cp = subprocess.run(["docker", "exec", cname, "bash", "-lc", copy_script],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=300)
        if cp.returncode != 0:
            infra_error = "artifact copy failed: " + cp.stdout[-500:]
    except Exception as exc:
        infra_error = f"{type(exc).__name__}: {exc}"
    finally:
        subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    info = parse_artifacts(args.results, project, vuln)
    entry.update(info)
    entry["exit_code"] = exit_code
    entry["timed_out"] = timed_out
    entry["infra_error"] = infra_error
    entry["duration_seconds"] = round(time.time() - started, 1)
    entry["finished_at"] = now()
    entry["status"] = "infra_error" if infra_error and "core_success" not in info else classify(info, timed_out, exit_code)
    with SUMMARY_LOCK:
        entries[f"{project}/{vuln}"] = entry
        save_summary(summary_path, manifest, entries)
    print(f"[{entry['status']}] {project}/{vuln} in {entry['duration_seconds']}s "
          f"(stopped={entry.get('stopped_reason')}, llm={entry.get('llm_calls')}, "
          f"tried={entry.get('candidates_tried')})", flush=True)
    return entry


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--image", default=DEFAULT_IMAGE)
    parser.add_argument("--repo", default=str(ROOT))
    parser.add_argument("--results", default=str(ROOT / "results"))
    parser.add_argument("--logs", default=str(ROOT / "logs"))
    parser.add_argument("--conda", default=str(Path.home() / "multirepair-conda"))
    parser.add_argument("--proxy", default=os.environ.get("MR_PROXY", "http://127.0.0.1:7890"))
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--analysis-concurrency", type=int, default=1,
                        help="max CrashRepair/KLEE analyses across all containers; "
                             "0 explicitly disables shared locking for a controlled run")
    parser.add_argument("--only", action="append", default=[], help="project/vuln filter (repeatable)")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--fresh", action="store_true", help="delete previous results/log for each selected case")
    parser.add_argument("--resume", action="store_true", help="skip cases whose core_report.json already exists")
    parser.add_argument("--bootstrap-conda", action="store_true")
    parser.add_argument("--validation-minutes", type=int, default=45)
    parser.add_argument("--test-seconds", type=int, default=30)
    parser.add_argument("--patch-limit", type=int, default=10)
    parser.add_argument("--max-iterations", type=int, default=0, help="0 = use paper/config default (3)")
    parser.add_argument("--component1", default="Overall")
    parser.add_argument("--component2", default="Overall")
    parser.add_argument("--no-stop-early", action="store_true")
    parser.add_argument("--job-timeout", type=int, default=7200, help="wall clock seconds per vulnerability")
    parser.add_argument("--extra-args", default="", help="extra CLI flags forwarded to 'python -m multirepair repair'")
    args = parser.parse_args()
    args.repo = Path(args.repo).resolve()
    args.results = Path(args.results).resolve()
    args.logs = Path(args.logs).resolve()
    args.conda = Path(args.conda).resolve()
    (args.results / "run_manifest.json").parent.mkdir(parents=True, exist_ok=True)
    args.logs.mkdir(parents=True, exist_ok=True)

    dataset = discover(args.image)
    if args.only:
        wanted = set(args.only)
        dataset = [item for item in dataset if f"{item[0]}/{item[1]}" in wanted]
    if args.limit > 0:
        dataset = dataset[:args.limit]
    if args.list:
        for project, vuln in dataset:
            print(f"{project}/{vuln}")
        print(f"total={len(dataset)}")
        return 0
    if not dataset:
        print("no cases selected", file=sys.stderr)
        return 2

    if args.bootstrap_conda or not (args.conda / "bin" / "python").exists():
        ensure_conda(args.conda, args.image, args.proxy)
    manifest = {
        "script": str(Path(__file__).resolve()),
        "argv": sys.argv,
        "started_at": now(),
        "image": args.image,
        "docker_image_id": run(["docker", "image", "inspect", "-f", "{{.Id}}", args.image], check=False).stdout.strip(),
            "selected": [f"{p}/{v}" for p, v in dataset],
            "workers": args.workers,
            "analysis_concurrency": args.analysis_concurrency,
        "settings": {
            "component1": args.component1, "component2": args.component2,
            "validation_minutes": args.validation_minutes, "test_seconds": args.test_seconds,
            "patch_limit": args.patch_limit, "max_iterations": args.max_iterations or "config-default",
            "stop_early": not args.no_stop_early, "job_timeout": args.job_timeout,
            "extra_args": args.extra_args,
        },
    }
    summary_path = args.results / "summary.json"
    (args.results / "run_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    entries: Dict[str, Dict[str, Any]] = {}
    if args.resume and summary_path.is_file():
        try:
            old = json.loads(summary_path.read_text(encoding="utf-8"))
            entries = {f"{r['project']}/{r['vuln']}": r for r in old.get("results", [])}
        except Exception:
            entries = {}
    todo: List[Tuple[int, str, str]] = []
    terminal_without_report = {"repaired", "unrepaired", "scenario_error"}
    for i, (project, vuln) in enumerate(dataset):
        key = f"{project}/{vuln}"
        has_core = (args.results / project / vuln / "core_report.json").is_file()
        previous = entries.get(key)
        terminal_failure = (previous is not None
                            and previous.get("status") in terminal_without_report
                            and bool(previous.get("finished_at") or previous.get("elapsed_seconds")))
        if args.resume and not args.fresh and (has_core or terminal_failure):
            info = parse_artifacts(args.results, project, vuln) if has_core else {}
            old = dict(previous or {"project": project, "vuln": vuln, "resumed": True,
                                    "log": str(args.logs / project / vuln / "orchestrator.log")})
            old.update(info)
            if "core_success" in info:
                old["status"] = "repaired" if info.get("core_success") else "unrepaired"
            entries[key] = old
            print(f"[skip] {key} already terminal ({old['status']})", flush=True)
            continue
        todo.append((i, project, vuln))
    save_summary(summary_path, manifest, entries)
    print(f"[run] {len(todo)} to run, {len(dataset) - len(todo)} skipped, workers={args.workers}", flush=True)
    threads = max(1, args.workers)
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(run_one, i, p, v, args, manifest, summary_path, entries) for i, p, v in todo]
        for fut in concurrent.futures.as_completed(futures):
            try:
                fut.result()
            except Exception as exc:
                print(f"[runner] job thread crashed: {type(exc).__name__}: {exc}", flush=True)
    manifest["finished_at"] = now()
    (args.results / "run_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    save_summary(summary_path, manifest, entries)
    counts: Dict[str, int] = {}
    for e in entries.values():
        counts[e["status"]] = counts.get(e["status"], 0) + 1
    print("[done] " + json.dumps(counts, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
