# -*- coding: utf-8 -*-
"""
Provides an interface for interacting with the CrashRepair program analyzer.
"""
from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import tempfile
import time
import typing as t

try:  # POSIX only; Windows hosts never execute the analyzer directly
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

import attrs

from loguru import logger

from .exceptions import (
    AnalyzerCrashed,
    AnalyzerOutOfMemory,
    AnalyzerTimedOut,
)

if t.TYPE_CHECKING:
    from .scenario import Scenario

PATH_ANALYZER = "crepair"


def _env_int(name: str, default: int) -> int:
    value = os.environ.get(name)
    if value is None:
        return default
    try:
        return max(0, int(value.strip()))
    except ValueError:
        return default


def _ensure_kernel_build_alias(source_directory: str) -> None:
    """Bridge an image built under another WSL kernel release.

    CrashRepair's autotools scenarios were configured inside the Docker image
    on the build host's kernel and ship a ``Linux_<release>_<machine>.d`` build
    directory.  ``make`` derives that directory name from the *running*
    kernel, so on a host with a different WSL release zziplib (and similar
    autotools projects) fail immediately in ``cd Linux_..._runtime.d``.  When
    the running-kernel directory is absent but an image-built one exists, add
    a compatibility symlink inside this throw-away container's copy of the
    source tree.  The host checkout is never touched.
    """
    uname = getattr(os, "uname", None)
    if uname is None or not os.path.isdir(source_directory):
        return
    info = uname()
    wanted = f"{info.sysname}_{info.release}_{info.machine}.d"
    wanted_path = os.path.join(source_directory, wanted)
    if os.path.lexists(wanted_path):
        return
    try:
        entries = sorted(os.listdir(source_directory))
    except OSError:
        return
    built = [
        entry for entry in entries
        if entry.startswith("Linux_") and entry.endswith(".d")
        and os.path.isdir(os.path.join(source_directory, entry))
        and not os.path.islink(os.path.join(source_directory, entry))
    ]
    if not built:
        return
    try:
        os.symlink(built[0], wanted_path)
        logger.info(
            "created kernel build-directory compatibility alias %s -> %s in container source copy",
            wanted, built[0],
        )
    except OSError as exc:  # pragma: no cover - best effort compatibility
        logger.warning("could not create kernel build-directory alias: %s", exc)


@contextlib.contextmanager
def _dynamic_analysis_slot(heavy: bool = False):
    """Serialize memory-heavy dynamic analysis across containers.

    Every validation container shares ``/results`` (a host bind mount), so file
    locks there act as machine-wide semaphores.  The default of one slot keeps
    the peak memory of CrashRepair's KLEE runs bounded; operators can raise
    ``MULTIREPAIR_ANALYSIS_CONCURRENCY`` on machines with enough RAM.
    """
    directory = os.environ.get("MULTIREPAIR_LOCK_DIR", "/results")
    concurrency = _env_int("MULTIREPAIR_ANALYSIS_CONCURRENCY", 1)
    handles = []
    if concurrency <= 0:
        # Explicit escape hatch for a controlled single-case run while a
        # shared batch is busy.  Operators remain responsible for memory.
        logger.warning("dynamic-analysis slot locking disabled (concurrency <= 0)")
        yield
        return
    if fcntl is not None and os.path.isdir(directory):
        try:
            if heavy:
                # Known path-explosion cases (e.g. libjpeg CVE-2017-15232 can
                # peak above 40 GiB) acquire every slot at once: they wait
                # without occupying a partial set and keep new analyses from
                # starting while they run.
                logger.info(
                    f"heavy dynamic analysis: waiting for all {concurrency} slot(s) exclusively"
                )
                while not handles:
                    partial = []
                    for slot in range(concurrency):
                        path = os.path.join(directory, f".analysis.slot.{slot}")
                        candidate = open(path, "a+")
                        try:
                            fcntl.flock(candidate.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        except (BlockingIOError, OSError):
                            candidate.close()
                            break
                        partial.append(candidate)
                    if len(partial) == concurrency:
                        handles.extend(partial)
                        break
                    # Do not hold slot 0 while slot 1 is busy: that would
                    # idle a reusable resource and block ordinary analyses.
                    for candidate in partial:
                        try:
                            fcntl.flock(candidate.fileno(), fcntl.LOCK_UN)
                        except OSError:
                            pass
                        candidate.close()
                    time.sleep(0.5)
                logger.info(f"acquired all dynamic-analysis slots exclusively ({concurrency})")
            else:
                for slot in range(concurrency):
                    path = os.path.join(directory, f".analysis.slot.{slot}")
                    candidate = open(path, "a+")
                    try:
                        fcntl.flock(candidate.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except (BlockingIOError, OSError):
                        candidate.close()
                        continue
                    handles.append(candidate)
                    break
                if not handles:
                    # Prefer any slot that becomes free rather than blocking on a
                    # PID-selected slot: a later analysis can release the other
                    # slot while the selected one stays busy for up to an hour.
                    logger.info(
                        f"all dynamic-analysis slots are busy; waiting for any of "
                        f"{concurrency} slots"
                    )
                    while not handles:
                        for slot in range(concurrency):
                            path = os.path.join(directory, f".analysis.slot.{slot}")
                            candidate = open(path, "a+")
                            try:
                                fcntl.flock(candidate.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                            except (BlockingIOError, OSError):
                                candidate.close()
                                continue
                            handles.append(candidate)
                            break
                        if not handles:
                            time.sleep(0.5)
                logger.info(f"acquired dynamic-analysis slot ({handles[0].name})")
        except OSError as exc:  # pragma: no cover - lock is best effort
            logger.warning("dynamic-analysis lock unavailable: %s", exc)
            for candidate in handles:
                candidate.close()
            handles = []
    try:
        yield
    finally:
        for handle in handles:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            else:
                handle.close()

_CONFIG_TEMPLATE = """
dir_exp:{project_directory}
tag_id:{tag_id}
src_directory:{source_directory}
binary_path:{binary_path}
config_command:{prebuild_command}
build_command:{build_command}
test_input_list:{crashing_input}
{poc_list}
klee_flags:--link-llvm-lib=/CrashRepair/lib/libcrepair_proxy.bca {extra_klee_flags}
"""  # noqa: E501


@attrs.define(auto_attribs=True)
class Analyzer:
    scenario: Scenario
    timeout_minutes: int

    @classmethod
    def for_scenario(cls, scenario: Scenario, timeout_minutes: int) -> Analyzer:
        return Analyzer(scenario, timeout_minutes)

    @contextlib.contextmanager
    def _generate_config(self) -> t.Iterator[str]:
        """Generates a temporary configuration file for the analyzer."""
        scenario = self.scenario

        # cflags = (
        #     "CFLAGS=\"-g -O0 -static -Wno-error\" "
        #     "CXXFLAGS=\"-g -O0 -static -Wno-error\" "
        #     "LDFLAGS=\"-g -O0 -static -Wno-error\""
        # )
        # prebuild_flags = cflags
        # build_flags = cflags
        # build_command = scenario.build_command

        # # this is a bit of an unfortunate project-specific workaround
        # # for this particular scenario in libarchive, we can't pass the flags above to configure
        # if scenario.name == "CVE-2016-5844":
        #     cflags = (
        #         "CFLAGS=\"-fsanitize=signed-integer-overflow -g -O0 -static -Wno-error ${CFLAGS:-}\" "
        #         "LDFLAGS=\"-g -O0 -static -Wno-error ${LDFLAGS:-}\""
        #     )
        #     prebuild_flags = ""
        #     build_command = f"{build_command} {cflags}"
        #     build_flags = ""

        def write_config_to_file(filename: str) -> None:
            poc_list = f"poc_list:{scenario.crashing_input}" if scenario.crashing_input else ""
            contents = _CONFIG_TEMPLATE.format(
                project_directory=scenario.directory,
                tag_id=scenario.tag_id,
                source_directory=scenario.source_directory,
                binary_path=scenario.binary_path,
                prebuild_command=scenario.prebuild_command,
                build_command=scenario.build_command,
                crashing_input=scenario.crashing_command,
                poc_list=poc_list,
                extra_klee_flags=scenario.additional_klee_flags,
            )
            logger.debug(f"generated analyzer config:\n{contents}")
            with open(filename, "w") as fh:
                fh.write(contents)

        try:
            _, filename = tempfile.mkstemp()
            write_config_to_file(filename)
            yield filename
        finally:
            if os.path.exists(filename):
                os.remove(filename)

    def run(self, write_to: str) -> None:
        """Runs the analysis and writes its results to a given output directory.

        Raises
        ------
        AnalyzerCrashed
            If no localization file is produced by the analyzer.
        """
        shell = self.scenario.shell

        # destroy any existing contents of the analyzer output directory
        output_directory = f"/CrashRepair/output/{self.scenario.tag_id}"
        localization_filename = os.path.join(output_directory, "localization.json")

        logger.info(f"running analysis with timeout: {self.timeout_minutes} minutes")

        env = {
            "INJECT_CFLAGS": "-g -O0 -static -Wno-error",
            "INJECT_CXXFLAGS": "-g -O0 -static -Wno-error",
            "INJECT_LDFLAGS": "-Wno-error",
        }

        heavy_cases = {
            item.strip()
            for item in os.environ.get(
                "MULTIREPAIR_HEAVY_CASES", "libjpeg/CVE-2017-15232"
            ).split(",")
            if item.strip()
        }
        case_key = f"{getattr(self.scenario, 'subject', '')}/{getattr(self.scenario, 'name', '')}"
        with _dynamic_analysis_slot(heavy=case_key in heavy_cases):
            _ensure_kernel_build_alias(self.scenario.source_directory)
            with self._generate_config() as config_filename:
                timeout_seconds = self.timeout_minutes * 60
                logger.debug(f"wrote analyzer config file to: {config_filename}")
                command = f"{PATH_ANALYZER} --conf={config_filename}"
                tail = ""
                try:
                    # Capture the analyzer output so a failed run records the real
                    # tail (the old code left a "TODO" placeholder).  The output of
                    # one CrashRepair run is modest; the command still inherits the
                    # orchestration log for everything else.
                    completed = shell(
                        command,
                        env=env,
                        cwd=self.scenario.directory,
                        check_returncode=False,
                        capture_output=True,
                        timeout_seconds=timeout_seconds,
                    )
                    output = completed.stdout or ""
                    tail = "\n".join(output.strip().splitlines()[-40:])
                    returncode = completed.returncode
                except subprocess.TimeoutExpired as exc:
                    raw = exc.output or ""
                    if isinstance(raw, bytes):
                        raw = raw.decode("utf-8", "replace")
                    tail = "\n".join(raw.strip().splitlines()[-40:])
                    raise AnalyzerTimedOut(self.timeout_minutes, tail)

            # ensure that the results exist!
            if not os.path.exists(localization_filename):
                # A negative return code / 137 or the shell's "Killed" message is
                # how an OOM kill surfaces from the CrashRepair wrapper.  Keeping
                # this distinct from an ordinary analyzer crash prevents a
                # resource failure from being reported as a tool limitation.
                oom_markers = ("Killed", "Out of memory", "Cannot allocate memory", "MemoryError")
                if returncode in (-9, 137) or any(marker in tail for marker in oom_markers):
                    raise AnalyzerOutOfMemory(tail)
                raise AnalyzerCrashed(tail)

            if not os.path.exists(write_to):
                logger.warning(f"analysis output directory does not exist [{write_to}]: creating...")

            # FIXME since the analysis results can be pretty big, we should move rather than copy
            # copy across the analysis results
            shutil.copytree(output_directory, write_to)
            shutil.rmtree(output_directory, ignore_errors=True)
