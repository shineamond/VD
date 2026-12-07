# Function-Level Vulnerability Detection with PDBERT and Multi-Relational Graph Neural Networks

## Overview

This repository implements function-level vulnerability detection in C/C++ source code by combining PDBERT with a multi-relational graph neural network (GNN) and self-supervised graph pre-training.

The experimental pipeline covers dataset preparation, source revision recovery, statement-level graph extraction, duplicate and near-duplicate analysis, model training, and evaluation on PrimeVul and DiverseVul.

The experiments investigate whether explicit program structure and self-supervised graph pre-training improve vulnerability detection over a PDBERT baseline.

## Method

PDBERT encodes the input function. Statement representations are obtained by averaging the contextual token embeddings aligned with each statement. The graph contains three directed edge types:

- Control flow (CFG)
- Control dependence (CDG)
- Data dependence (DDG)

A two-layer relational GNN uses the three original edge types and their reverse counterparts. The mean-pooled graph representation is projected and combined with the PDBERT function representation through a learnable gated residual connection. Functions without an available graph use the textual representation alone.

During self-supervised pre-training, the PDBERT encoder is frozen and the graph branch learns to predict masked DDG edges using a biaffine decoder. The resulting graph backbone initializes the graph branch for supervised fine-tuning.

```mermaid
flowchart TD
    S[C/C++ function] --> E[PDBERT encoder]
    S --> J[Joern and statement extraction]
    E --> T[Contextual token embeddings]
    E --> C[Function representation]
    T --> N[Statement-level mean pooling]
    J --> G[CFG, CDG and DDG]
    N --> R[Relational GNN]
    G --> R
    R --> P[Graph mean pooling and projection]
    C --> F[Gated residual fusion]
    P --> F
    F --> H[Binary classifier]
```

Three configurations are compared using the same PDBERT initialization:

| Configuration | Model | Graph pre-training |
| --- | --- | --- |
| A | PDBERT | — |
| B | PDBERT + GNN | None (random graph initialization) |
| C | PDBERT + GNN | Self-supervised DDG edge prediction |

The supervised training budget is shared across configurations, but total compute is not matched because C includes an additional pre-training stage.

## Repository Structure

```text
VD/
├── config/                  # Model, experiment and toolchain configuration
├── make/                    # Dataset, graph and model workflow targets
├── manifests/               # Dataset releases and source recovery metadata
├── pipeline/
│   ├── adapter/             # Dataset ingestion and canonicalization
│   ├── source/              # Source context and revision metadata
│   ├── project_context/     # Git acquisition and source revision recovery
│   ├── joern/               # Program analysis and graph extraction
│   ├── statement_extract/   # Statement-level graph construction
│   ├── dedup/               # Duplicate analysis and function families
│   └── pdbert/              # Input preparation, models, training and evaluation
├── schemas/                 # Data schemas
├── scripts/                 # Setup and release preparation utilities
├── Makefile
└── requirements.txt
```

The main model implementation is in [pipeline/pdbert/](pipeline/pdbert/), and the primary experiment configuration is [config/pdbert/main.json](config/pdbert/main.json).

## Requirements

- Linux, Bash, GNU Make and Git
- Python 3.12
- PyTorch with a CUDA-compatible GPU build for the main experiments
- JDK 21 and Joern 4.0.579 for graph extraction
- Sufficient storage for source repositories, graph artifacts, embedding caches and checkpoints

```bash
git clone https://github.com/shineamond/VD.git
cd VD

python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Install a PyTorch build compatible with your CUDA runtime. The Python package versions are specified in [requirements.txt](requirements.txt).

For source-level graph extraction, install JDK 21, configure `JAVA_HOME`, and run:

```bash
bash scripts/setup_toolchain.sh
```

The script installs the pinned Joern release and generates `config/toolchain.env`. Alternatively, configure a local Joern installation using [config/toolchain.env.example](config/toolchain.env.example).

## Datasets

The experiments use two C/C++ function-level vulnerability datasets:

- [PrimeVul](https://github.com/DLVulDet/PrimeVul): original classification splits and v0.1 source-context data.
- [DiverseVul](https://github.com/wagner-group/diversevul): the 2023-07-02 release and its metadata.

PrimeVul retains its official chronological split. DiverseVul is split by function family with a target ratio of 80/10/10 and split seed 42. Function families are constructed from duplicate and near-duplicate relations, together with official patch pairs for PrimeVul or project/commit relations for DiverseVul. Cross-split families in PrimeVul and mixed-label groups are tracked for sensitivity analysis rather than silently relabeled.

The resulting experimental splits contain:

| Dataset | Train | Validation | Test |
| --- | ---: | ---: | ---: |
| PrimeVul | 175,987 | 25,414 | 25,825 |
| DiverseVul | 260,676 | 33,128 | 33,057 |

Pinned release descriptors and checksums are maintained under [manifests/releases/](manifests/releases/).

## Pre-trained PDBERT

Download `PDBERT_data.zip` from the official [Zenodo release (record 10140638)](https://zenodo.org/records/10140638). Extract the `PDBERT_data/data/models/pdbert-base` subtree to `../models/pdbert-base`, or provide its location through `PDBERT_MODEL_DIR`.

The checkpoint is verified against [pdbert_release_v1.json](config/baselines/primevul/pdbert_release_v1.json):

```bash
python -m pipeline.pdbert.verify_model \
    --model-dir ../models/pdbert-base
```

## Reproducing Experiments

### 1. Prepare the data artifacts

The default data root is `../data`. It can be overridden with the Make variable `DATA_ROOT`. The main model workflow expects completed, versioned upstream artifacts rather than raw dataset files alone.

For an artifact-based reproduction, restore the following directories under the data root. The experiment archive stores the large artifacts separately from Git; access to that archive is required.

| Location (relative to data root) | Required directory |
| --- | --- |
| `processed/<dataset>/` | `canonical/` |
| `artifacts/<dataset>/` | `<dataset>_evaluation_cohort_v1/` |
| `artifacts/primevul/` | `primevul_protocol_pools_v10/` |
| `artifacts/diversevul/` | `diversevul_family_protocol_pools_v5/` |
| `artifacts/<dataset>/` | `<dataset>_hard_equivalence_v5/` |
| `artifacts/<dataset>/` | `git_authoritative_statement_graphs_v12/` |
| `artifacts/<dataset>/` | `git_authoritative_statement_graphs_effective_v13/` |

Here, `<dataset>` is either `primevul` or `diversevul`. Extract the corresponding archives while preserving their directory structure and completion metadata.

If restoring already prepared model inputs and the embedding cache, the additional directories are `pdbert_frozen_prepared_v4/` and `pdbert_contextual_ssl_cache_v2/` under `artifacts/<dataset>/`. Otherwise, generate them in the next step.

For rebuilding upstream artifacts from source, the following Make targets provide the major workflows:

| Stage | PrimeVul | DiverseVul |
| --- | --- | --- |
| Dataset ingestion | `primevul-ingest` | `diversevul-ingest` |
| Source revision recovery | `primevul-git` | `diversevul-git` |
| Graph extraction | `primevul-joern-git` | `diversevul-joern-git` |
| Duplicate analysis and protocol | `primevul-dedup` | `diversevul-dedup` |
| Evaluation cohort | `primevul-evaluation-cohort` | `diversevul-evaluation-cohort` |

These workflows are not a single fresh-clone reproduction command. Raw release files must first be downloaded according to the release descriptors. Source recovery may require existing Git caches, network access and dataset-specific remediation. For PrimeVul, the source file contents can be synchronized using `make primevul-file-contents-sync` before ingestion. Consult [make/](make/) for stage-specific inputs and overrides.

### 2. Prepare model inputs and build the SSL cache

Run the commands from the repository root in the activated Python environment. Select a dataset and paths:

```bash
export DATA_ROOT=../data
export PDBERT_MODEL_DIR=../models/pdbert-base
export PDBERT_DEVICE=cuda
export PDBERT_MODE=main

DATASET=primevul  # or diversevul

make pdbert-prepare DATASET="$DATASET"
make pdbert-cache DATASET="$DATASET"
```

The cache contains contextual representations for training data used by self-supervised graph pre-training. The main experiment uses FP32 by default.

### 3. Train and evaluate configurations A, B and C

```bash
for SEED in 0 1 2 3 4; do
    make pdbert-ssl-seed DATASET="$DATASET" SEED="$SEED" || exit 1

    for ARM in A B C; do
        make pdbert-run-seed DATASET="$DATASET" ARM="$ARM" SEED="$SEED" || exit 1
        make pdbert-evaluate DATASET="$DATASET" ARM="$ARM" SEED="$SEED" || exit 1
    done
done
```

Only configuration C uses the seed-specific SSL checkpoint. In main mode, supervised training selects the checkpoint by validation average precision (AP), selects the classification threshold by validation F1, and produces test scores without using test labels. The evaluation stage then computes test metrics using the fixed scores and threshold.

The main configuration uses a two-layer GNN with hidden size 256, up to three SSL epochs (at most 12,000 steps), and five supervised epochs. See [main.json](config/pdbert/main.json) for the complete hyperparameters.

### 4. Aggregate results

```bash
make pdbert-summary DATASET="$DATASET"
```

The default summary uses seeds 0–4 and 2,000 paired bootstrap resamples at the function-family level. Repeat steps 2–4 with the other dataset.

For an existing completed training run, `pdbert-score-test` can regenerate test scores without retraining. It accepts the same `DATASET`, `ARM` and `SEED` variables.

## Experimental Results

Average precision (AP) is the primary metric. The following results are reported on the full test sets as mean ± sample standard deviation over five seeds. AP and F1 are expressed as percentages.

| Dataset | Configuration | AP (%) | F1 (%) |
| --- | --- | ---: | ---: |
| PrimeVul | A | **15.35 ± 0.50** | 22.90 ± 0.33 |
| PrimeVul | B | 15.16 ± 0.98 | 22.81 ± 0.61 |
| PrimeVul | C | 15.06 ± 1.37 | **22.96 ± 1.00** |
| DiverseVul | A | 20.14 ± 2.72 | 26.27 ± 0.88 |
| DiverseVul | B | 20.77 ± 1.47 | 27.36 ± 0.39 |
| DiverseVul | C | **21.75 ± 1.96** | **27.43 ± 0.64** |

The four primary AP comparisons are shown below in percentage points, with nominal 98.75% paired function-family bootstrap confidence intervals (Bonferroni correction for four comparisons).

| Dataset | Comparison | Mean AP difference | 98.75% CI |
| --- | --- | ---: | ---: |
| PrimeVul | C − A | −0.30 | [−0.76, 0.18] |
| PrimeVul | C − B | −0.10 | [−0.45, 0.22] |
| DiverseVul | C − A | +1.61 | [−0.33, 4.02] |
| DiverseVul | C − B | +0.98 | [−0.35, 2.70] |

Configuration C achieves higher mean AP on DiverseVul but not on PrimeVul. All four confidence intervals include zero; the experiments therefore do not establish a consistent AP advantage for the proposed model or for graph pre-training under the evaluated conditions. This does not establish equivalence between configurations.

The evaluation also reports precision, recall, ROC-AUC, MCC, sensitivity analyses and paired-function ranking metrics for PrimeVul.

## Artifacts

Raw datasets, model weights, generated graphs, caches and experiment outputs are stored outside the repository. They are not included in a Git clone.

The default experiment output locations under `DATA_ROOT/artifacts/<dataset>/` are:

| Directory | Contents |
| --- | --- |
| `pdbert_frozen_prepared_v4/` | Prepared model inputs |
| `pdbert_contextual_ssl_cache_v2/` | Training embedding cache |
| `pdbert_ssl_runs_v1/main/seed-<seed>/` | SSL checkpoints and metadata |
| `pdbert_abc_runs_v1/main/<arm>/seed-<seed>/` | Supervised checkpoints, predictions and evaluation |
| `pdbert_abc_runs_v1/main/summary/` | Aggregated metrics and bootstrap comparisons |

The final summary includes `summary.csv`, `summary.json` and `comparisons.csv`.

The experiment archive is maintained separately; no public download link is provided here. Access to the original datasets and checkpoint is available through the upstream links below.

## References

- [PDBERT — official implementation](https://github.com/ZJU-CTAG/PDBERT)
- [PDBERT — pre-trained model and data](https://zenodo.org/records/10140638)
- [PrimeVul — dataset and benchmark](https://github.com/DLVulDet/PrimeVul)
- [DiverseVul — dataset](https://github.com/wagner-group/diversevul)
- [Joern — code property graph analysis](https://github.com/joernio/joern)
