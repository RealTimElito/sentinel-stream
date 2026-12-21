# Reproducibility for the next measurement

Registered 2026-12-13 with `docs/research/DATASET_QUALIFICATION.md`. This note pins the measurement environment and the files that stay byte-identical. It does not fit a model, fetch a dataset, start a capture, or read Friday morning index 78426 onward, Friday DDoS, Infiltration, or PortScan.

`production_ready` stays false.

## Pins

Install these exact versions before any later fit:

```
python -m pip install 'scikit-learn==1.9.1' 'xgboost==3.4.1'
```

- scikit-learn `1.9.1`
- xgboost `3.4.1`
- `LogisticRegression(C=1.0)`

The historical constructor also sets `solver="lbfgs"`, `class_weight="balanced"`, and `random_state=7`, and it standardizes with moments fit on the training slice only. `max_iter` is 400 on the full fit path. Those settings stay with `C=1.0`. Changing them is a new experiment, not a reproduction.

On scikit-learn 1.9.1 the penalty argument is `C`. The historical fit used `alpha=1.0`, which is the same penalty as `C=1.0`. scikit-learn 1.10 is not the CI pin. It requires Python 3.12 or newer, and the CI interpreter is Python 3.11. A 1.10 comparison belongs in a new evidence file.

`requirements-ci.txt` already pins `scikit-learn==1.9.1` and leaves `xgboost>=2.0.0`. `requirements.txt` leaves both libraries as floors (`scikit-learn>=1.3.0`, `xgboost>=2.0.0`). This note does not edit those files. The measurement pin is the exact pair above. A later fit records the versions it actually imports and stops if they differ.

The historical CPU record used numpy `2.5.5` and `OMP_NUM_THREADS=8`. Those are observations of that record. A later fit records the numpy version and thread setting it actually used. Device remains `cpu`.

## Interpreters

- CI uses Python 3.11 on `ubuntu-26.04`, as `.github/workflows/ci.yml` sets `python-version: '3.11'`.
- Local measurement runs use Python 3.12.

The same two library pins apply to both interpreters. Commands use `python` on `PATH` after that interpreter is selected. They do not embed a machine-specific interpreter path.

## Commands

Paths are repository-relative. An absolute path is a protocol violation. `PYTHONPATH` is `.` when a script imports the tree.

This plan does not run the commands below. They are the registered shape for a later run that has already passed the license, redistribution, and label-timing gate in the qualification note.

Check the validation file before trusting a working tree:

```
python -c "import hashlib, pathlib; p = pathlib.Path('eval/cicids2017_validation.json'); print(hashlib.sha256(p.read_bytes()).hexdigest())"
```

The printed digest must be `0d4ce12f8de1bfca4dd403c3b7c0f8386f5dd39ecd1121a546d3de6fba194a0d`.

The registered logistic reproduction entry point is:

```
PYTHONPATH=. python scripts/repro_sklearn_tabular.py --raw-dir data/raw
```

`--raw-dir` is a relative directory. The script checks the validation digest before it loads rows, and the development loader stops before Friday morning index 78426. Reserved captures are not the input. The script, as it stands, writes `coordination/evidence/DETECT/REPRO_SKLEARN_<version>.json` and can replace `REPRO_SKLEARN_VERDICT.json`. Those files are already hashed below. A later run writes a new filename and leaves the hashed files in place. This plan does not run the script and does not change it.

`scripts/compare_tabular_baselines.py` defaults `--summary` to `eval/cicids2017_tabular_baselines.json`. That default would rewrite a locked file. A later invocation passes a new `--summary` and a new `--evidence` path:

```
PYTHONPATH=. python scripts/compare_tabular_baselines.py --raw-dir data/raw --summary coordination/evidence/DETECT/TABULAR_NEW.json --evidence coordination/evidence/DETECT/TABULAR_EVIDENCE_NEW.json
```

This plan does not run that command. `TABULAR_NEW.json` in the example is a placeholder name for a file that does not yet exist. It is not one of the hashed paths below.

The cross-dataset entry point refuses a real dataset id and can fit only the synthetic contract fixture. It reads `docs/research/CROSS_DATASET_QUALIFICATION.json`. It checks the validation digest above before it does either, and it does not rewrite that file. It does not take a raw-data directory and it does not fetch.

```
PYTHONPATH=. python scripts/evaluate_cross_dataset.py --dataset synthetic
PYTHONPATH=. python scripts/evaluate_cross_dataset.py --dataset ctu-13
PYTHONPATH=. python scripts/evaluate_cross_dataset.py --dataset ctu-13-pcap
PYTHONPATH=. python scripts/evaluate_cross_dataset.py --dataset cse-cic-ids2018
PYTHONPATH=. python scripts/evaluate_cross_dataset.py --dataset unsw-nb15
PYTHONPATH=. python scripts/evaluate_cross_dataset.py --dataset iot-23
```

A real dataset exits 2 and prints `fetched: false`. Completing the qualification note does not open a real file. The synthetic command fits only when the imported versions are scikit-learn `1.9.1` and xgboost `3.4.1`, with `LogisticRegression(C=1.0)`. A different imported version exits 3 and does not fit. `production_ready` stays false.

The offline packet path in `src/detection/offline_packets.py` emits both schemas from synthetic packets. A truncated record carries original length and captured length as distinct fields. The contract length is the original length. Timestamps on that path are seconds. A microsecond clock converts once through `microseconds_to_seconds`. The path does not read a pcap, a capinfos file, or a labeled flow table.

`scripts/download_dataset.py` and `scripts/prepare_dataset.py` are outside this plan.

If a later logistic refit of the published 80,000-row development fold is authorized, absolute gaps against `eval/cicids2017_tabular_baselines.json` must be at most 0.005 for PR-AUC and ROC-AUC and 0.01 for precision, recall, and false-positive rate. A larger gap is written to a new file. The historical JSON is not overwritten.

## Byte-identical files

These three files are historical measurements. They stay byte-identical. This plan does not rewrite them. A later command that would replace them is pointed at a new path instead.

| Path | SHA-256 |
| --- | --- |
| `eval/cicids2017_validation.json` | `0d4ce12f8de1bfca4dd403c3b7c0f8386f5dd39ecd1121a546d3de6fba194a0d` |
| `eval/cicids2017_tabular_baselines.json` | `9d0ee44b8d8d93d0cd61850dba028ef9accc2d615db4970ab217b35c4b0f4209` |
| `coordination/evidence/DETECT/DEPLOYABLE_COMPARISON.json` | `fc63b9a63355fbb6ae7cd80f6fda5a9547381cef2e345694868847743a966b3b` |

`eval/cicids2017_validation.json` is the file named in the qualification plan. Its digest is the one above.

The records below are the measurement files this plan cites. They were hashed on this branch and left unchanged. A later preregistration that replaces one of them says so and publishes the new digest in the same change.

| Path | SHA-256 |
| --- | --- |
| `coordination/evidence/DETECT/RUNTIME_FEATURE_RESEARCH.json` | `e606ba09b290894fb84fe451abb1bb47b3fd8c2b20c1f8fecddc2f12b4b9441f` |
| `coordination/evidence/DETECT/CALIBRATION_FOLDS.json` | `2c48278d1af962b7c4a83df77acf6b58394ffec16483e8e0e94332abbaca50eb` |
| `coordination/evidence/DETECT/FOLD_MANIFEST.json` | `91b10170e9571ca53992f196f03db90b6d3165b2877a0e8bf745c557084a477b` |
| `coordination/evidence/DETECT/REPRO_SKLEARN_1_9_1.json` | `33b427bdf65c7be7fff7a72181c058c69798b0f44d59ef3d4baac2916b3e3147` |
| `coordination/evidence/DETECT/REPRO_SKLEARN_1_10_0.json` | `36e7e1e0f9f064538199bc0a3c256e62c925e1360b36d67471c34c7f1d5dd51d` |
| `coordination/evidence/DETECT/REPRO_SKLEARN_VERDICT.json` | `341419706f06a67c2883fdf0d5d529dd348b7e9a5b2d59449d91157b1493cfc0` |
| `coordination/evidence/DETECT/HGB7_COMPARISON.json` | `99185b6ec4e428f0e98956e8971e659bbd12d0458143d47577f7d06f787c3f13` |
| `coordination/evidence/DETECT/FEATURE_CONTRACT.json` | `58481c2bb68cd24b5be64e93606e643c3f79780cf12aba79908faec3e28a2377` |
| `coordination/evidence/DETECT/EXPERIMENT_MANIFEST.json` | `4b71a5fb3a786eab3279dc4f57184940fbe731193f4237394597884984ee0d3e` |

## Populations that stay sealed

The development-fold protocol already seals these populations. This plan does not open them.

- Friday morning rows at index 78426 and later, and the whole Friday DDoS file. Development loaders stop before index 78426.
- `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` and `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`.
- The sealed validation sample, 4,000 rows, row-id SHA-256 `c74c0e8330ba532ed8843e5c9ab0434370bd20593b60d8d2dc7d3349a9e8d78a`.
- The reserved calibration sample, 2,000 rows, SHA-256 `61be6a0a5d2965b72693ca8021740c87bc2eaa85ef6da01c8e6d538eda8fb888`.

Inventory, indexing, and feature-loader code are unchanged by this plan.
