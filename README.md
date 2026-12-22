## MultiRepair

This repository shows the source code of the paper `Seeing the Forest and the Trees: Multi-Granularity Vulnerability Cause-Guided Vulnerability Repair with Trace-level Context`.
MultiRepair is an LLM-based automated vulnerability repair system built on the [CrashRepair](https://github.com/nus-apr/CrashRepair) / [VulnLoc](https://github.com/VulnLoc/VulnLoc) benchmark. It improves iterative repair with trace-level context and multi-granularity root-cause-guided patch generation.

## Workflow

MultiRepair follows the four-step workflow of the paper:

1. **Dynamic localization.** VulnLoc (KLEE taint analysis) produces the suspicious line, taint facts and the crash call chain.
2. **Trace-level context.** MultiRepair combines the dynamic trace with a static actual-to-formal parameter mapping (Clang AST, with a tree-sitter fallback) to reconstruct inter-procedural value propagation.
3. **Multi-granularity root-cause analysis.** The suspicious line is split into statement-, expression- and token-level candidate causes and scored with contrastive Chain-of-Thought prompting.
4. **Root-cause-guided patch generation and iterative refinement.** Each candidate guides patch generation; validation results become negative examples and refinement seeds for the next round (up to `MULTIREPAIR_MAX_ITERATIONS`, default 3).

## Repository layout

```
MultiRepair/
├── src/multirepair/
│   ├── core/                 # paper algorithms, independent of CrashRepair
│   │   ├── static/           # Clang AST / tree-sitter actual-formal mapping
│   │   ├── trace.py          # dynamic trace and localization parsing
│   │   ├── context.py        # trace-level inter-procedural context builder
│   │   ├── rootcause.py      # statement / expression / token candidate causes
│   │   ├── prompts.py        # contrastive Chain-of-Thought prompts
│   │   ├── llm.py            # OpenAI-compatible client and response parsing
│   │   ├── patch.py          # patch materialization and application
│   │   └── engine.py         # iterative generate / verify / refine loop
│   ├── crashrepair/          # build, analysis and validation runtime (from CrashRepair)
│   │   ├── core_adapter.py   # connects Scenario to multirepair.core
│   │   ├── scenario.py       # scenario lifecycle and repair orchestration
│   │   ├── analyzer.py       # VulnLoc / KLEE invocation
│   │   ├── candidate.py      # test runner and candidate bookkeeping
│   │   ├── llm_repair.py     # legacy single-shot generator
│   │   └── cli.py            # command-line interface
│   └── templates/            # prompt templates
└── scripts/
    ├── run_dataset.py        # batch runner with Docker isolation and resume
    └── summarize_results.py  # read-only result aggregation
```

## Install VulnLoc+ Benchmark
___Method 1___: Download docker image (Recommended)
```
docker pull fino2020/looprepair:v1.0
```

___Method 2___: Build from source code.

Use [CrashRepair](https://github.com/nus-apr/CrashRepair) project to download the source code. And the original VulnLoc dataset is provided by [VulnLoc](https://github.com/VulnLoc/VulnLoc).

```
git clone https://github.com/nus-apr/CrashRepair.git
cd CrashRepair
./scripts/install
```

It is worth noting that some projects should be executed with special version (project version):
```
spdlog==v1.12.0
z3==z3-4.13.4
pegtl==main
```
Please `git checkout` to the special version of these three project when install VulnLoc+ dataset. Otherwise, this dataset project will error. For example:
```
git clone https://github.com/gabime/spdlog.git
cd spdlog # enter the spdlog directory
git checkout v1.12.0
```

Furthermore, the built `crepair:aio` image from this method is 24.6GB in size, so please check that the installed image is correct.

## Run MultiRepair
> ___Base Environment___:
> &ensp;&ensp;This project is built in a docker environment under WSL2 (Specifically Ubuntu 22.04) with Python 3.11+ (using Anaconda/Miniconda). So, please:
> > 1. Install Ubuntu 22.04 (I'm not sure whether other Ubuntu version is OK, but this version is suitable) by yourself.
> > 2. Install docker under Ubuntu 22.04.

___Step 1___: Download our MultiRepair project to `path/to/multirepair`. The `path/to/multirepair` is the directory path of your project location, replace it using your own path, the same as following ___Steps___.

```
git clone https://github.com/Fino2020/MultiRepair.git path/to/multirepair
```

___Step 2___: If you have installed the docker image, use the following code to create the container. Replace `path/to/multirepair` using your own directory path.

```
mkdir -p path/to/multirepair/results path/to/multirepair/logs
docker run --name MultiRepair \
  -v path/to/multirepair:/repo \
  -v path/to/multirepair/results:/results \
  -v path/to/multirepair/logs:/logs \
  -w /repo -dit fino2020/looprepair:v1.0 bash
```

___Step 3___: Use the following code to get into the container.

```
docker exec -it MultiRepair bash
```

___Step 4___: Install Miniconda3 inside the container.

1. _Download Miniconda3._
    ```
    wget https://mirrors.tuna.tsinghua.edu.cn/anaconda/miniconda/Miniconda3-latest-Linux-x86_64.sh
    ```
2. _Install Miniconda3 in batch mode._
    ```
    bash Miniconda3-latest-Linux-x86_64.sh -b -p $HOME/miniconda3
    ```
3. _Initialize conda in `~/.bashrc`._
    ```
    $HOME/miniconda3/bin/conda init bash
    source ~/.bashrc
    ```
4. _Check whether conda is installed._
    ```
    conda -V
    ```

___Step 5___: Create a virtual environment.

```
conda create -n multirepair python=3.11 -y
conda activate multirepair
```

___Step 6___: Install the packages required by MultiRepair. Add `-i https://mirrors.tuna.tsinghua.edu.cn/pypi/web/simple` if you need a PyPI mirror.

```
cd /repo
pip install -r requirements.txt
```

The runtime needs `openai`, `loguru`, `json_repair`, `attrs`, `tqdm`, and `tree_sitter` + `tree_sitter_c`. Clang is used for the primary static backend when available; tree-sitter is used automatically as a fallback.

___Step 7___: Configure the LLM endpoint in `.env` in the repository root.

```
cp .env.example .env
```

Edit `.env` and fill in `OPENCODE_URL`, `OPENCODE_GO_API_KEY`, and the model name:

```
OPENCODE_URL=https://opencode.ai/inference/go/openai/v1
OPENCODE_GO_API_KEY=""
MULTIREPAIR_MODEL=
```

Any OpenAI-compatible endpoint can be used. The remaining options in `.env.example` control the temperature, iteration depth (`MULTIREPAIR_MAX_ITERATIONS`, default `3`), negative-example memory, context budget, and timeouts. `.env` is ignored by git and is never uploaded.

___Step 8___: Run repair.

1. _Run a single vulnerability inside the container._ The program is restored after every patch attempt.

    ```
    cd /repo/src
    python -m multirepair repair --Component1 Overall --Component2 Overall \
      /data/vulnloc/<project>/<vuln>/bug.json
    ```

    Useful options: `--max-iterations N`, `--max-llm-calls N`, `--max-negative-examples N`, `--no-context` (context ablation), and `--Component1 Remove_Granularity` (statement-only ablation).

2. _Run the whole benchmark from the Linux/WSL host that owns the Docker daemon (recommended)._ Each case runs in a throwaway container, so `/data/vulnloc` in the image stays unchanged. The runner bootstraps a Python environment automatically on the first run. It expects a proxy at `127.0.0.1:7890` by default; pass `--proxy ""` when no proxy is needed, or `--proxy http://host:port` for your own proxy.

    ```
    cd path/to/multirepair
    python3 scripts/run_dataset.py --list
    python3 scripts/run_dataset.py --proxy "" --workers 8 --analysis-concurrency 1 \
      --job-timeout 21600 --resume
    ```

    Add `--only <project>/<vuln>` to select a case, `--fresh` to rerun it, and `--conda <path>` to use a specific Python environment inside the container. Dynamic analysis is memory-heavy, so keep `--analysis-concurrency 1` unless the host has enough memory.

Per-case artifacts are written to `results/<project>/<vuln>/` (`patches/*.diff`, `patches/*.json`, `core_report.json`, `candidates.json`, `report.json`, and the `analysis/` directory). Logs are written to `logs/<project>/<vuln>/`. Both directories are ignored by git.
