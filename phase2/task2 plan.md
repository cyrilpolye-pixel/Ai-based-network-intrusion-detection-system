# Task 2 Reference: CICIDS2017 Offline Evaluation

> **Status:** Script built and verified; **full 8-CSV evaluation pending**. Chronological work log and provenance disclosures live in [`PHASE2_LOG.md`](./PHASE2_LOG.md).

## Script & Command
- **Script:** [`eval_cicids.py`](./eval_cicids.py) (mirrors `CNN1D_Binary`, `CNN1D_Attack`, and `preprocess()` from `ids/app.py` verbatim; `--batch-size 1024`, `--chunk-size 100000`).
- **Full run command** (from project root `C:\Users\anna\projects\ainids`, ~55–65 min total on local CPU at ~803 rows/s):
  ```powershell
  ids\.venv\Scripts\python.exe phase2\eval_cicids.py --data-path ids\data --output-dir phase2\results
  ```
- **Run in multiple sittings / resume after stopping:**
  ```powershell
  # Process 2 unfinished CSVs and stop cleanly:
  ids\.venv\Scripts\python.exe phase2\eval_cicids.py --data-path ids\data --output-dir phase2\results --resume --max-files 2
  # Run again later to continue & auto-merge once all 8 files finish:
  ids\.venv\Scripts\python.exe phase2\eval_cicids.py --data-path ids\data --output-dir phase2\results --resume
  ```
  *(Per-file atomic checkpoints live in `phase2/results/checkpoints/`; stopping mid-file leaves only a `.part.csv` that restarts cleanly next time. You can also target specific files with `--only-file <name>`.)*
- **Re-plot PNG only** (from an existing `cicids_metrics.json`):
  ```powershell
  ids\.venv\Scripts\python.exe phase2\eval_cicids.py --plot-from-metrics phase2\results\cicids_metrics.json --output-dir phase2\results
  ```

## Key Design Constraints
- `scaler.pkl` (`StandardScaler`, 78 features) has no `feature_names_in_`, so features are sliced **positionally**; `eval_cicids.py` verifies all 78 column names/positions against `ids/app.py`.
- `Web Attack` dash/replacement-character variants (`–`, `—`, `-`, `\x96`, `â€“`, `\ufffd`) are normalized explicitly and logged in `cicids_metrics.json`. Unmapped/missing labels are **never dropped silently** (`is_mapped=False` in CSV, counted in `unmapped_label_counts`).
- Refuses to overwrite existing results unless `--overwrite` is passed.

## Expected Outputs (`phase2/results/`)
- `cicids_predictions.csv` — `source_file,row_index,true_label_raw,true_label_mapped,is_mapped,binary_true,stage1_pred_binary,stage1_prob_attack,stage1_confidence,pred_label,pred_confidence`
- `cicids_metrics.json` — metadata, provenance note, normalization/unmapped counts, binary metrics, 15-class metrics, Stage 2 diagnostic.
- `cicids_confusion_matrix.png` — 15-class confusion matrix heatmap (`matplotlib` `Agg` backend).
