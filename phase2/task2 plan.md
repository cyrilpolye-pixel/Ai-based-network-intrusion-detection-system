# Task 2 Plan: CICIDS2017 Offline Evaluation

## Goal
Build `phase2/eval_cicids.py` to evaluate the **exact same saved `StandardScaler` and two-stage 1D-CNN** used by `ids/app.py` on CICIDS2017 CSV files, saving raw predictions and scikit-learn metrics/plots without modifying existing project code.

## Scope & Rules
- Do **not** modify any existing project code (read/import models and helpers only).
- Save raw prediction outputs under `phase2/results/` (and never edit raw result files after they are written).
- Copy or preserve any raw evaluation artifacts cleanly; never fabricate, estimate, or fill in numbers.
- Report every dataset label that cannot be mapped to the model's classes — **never drop them silently**.

## Verified Repository Facts
- **Model & preprocessing files** (in `ids/models/`):
  - `cnn1d_binary.pth` (`CNN1D_Binary` in `ids/app.py` — Stage 1: `0` = `BENIGN`, `1` = `ATTACK`, using `argmax`).
  - `cnn1d_attacks_only.pth` (`CNN1D_Attack` in `ids/app.py` — Stage 2: 14 attack classes).
  - `scaler.pkl` (`StandardScaler`, `n_features_in_ = 78`, **`feature_names_in_` is `False`** — ordering is positional!).
  - `label_encoder_attacks.pkl` (14 classes):
    `['Bot', 'DDoS', 'DoS GoldenEye', 'DoS Hulk', 'DoS Slowhttptest', 'DoS slowloris', 'FTP-Patator', 'Heartbleed', 'Infiltration', 'PortScan', 'SSH-Patator', 'Web Attack \ufffd Brute Force', 'Web Attack \ufffd Sql Injection', 'Web Attack \ufffd XSS']`
    *(Note: the 3 `Web Attack` class names contain the Unicode replacement character `\ufffd` in the saved encoder.)*
- **Existing preprocessing (`ids/app.py` -> `preprocess(df)`):**
  - Strips whitespace from column names.
  - Drops `Flow ID`, `Src IP`, `Src Port`, `Dst IP`, `Dst Port`, `Protocol`, `Timestamp`, `Label` if present.
  - Renames abbreviated CICFlowMeter headers via `rename_dict`.
  - Keeps numeric columns only, replaces `inf`/`-inf` with `NaN`, fills `NaN` with `0`.
  - Because `scaler` has no `feature_names_in_`, slices `df.iloc[:, :78]` positionally before `scaler.transform(df.values)`.
- **Dataset location already present:** `ids/data/` contains all 8 CICIDS2017 CSVs:
  - `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`
  - `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`
  - `Friday-WorkingHours-Morning.pcap_ISCX.csv`
  - `Monday-WorkingHours.pcap_ISCX.csv`
  - `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv`
  - `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`
  - `Tuesday-WorkingHours.pcap_ISCX.csv`
  - `Wednesday-workingHours.pcap_ISCX.csv`
- **Important caveat:** Note that `Destination Port` is NOT in `cols_to_drop`, whereas `Dst Port` is — confirm during implementation that the resulting 78 columns match `ids/app.py`'s `feature_columns` list and report any mismatch (do not silently ignore).
- **Pretrained model provenance (confirmed by user):** The two-stage 1D-CNN models (`cnn1d_binary.pth`, `cnn1d_attacks_only.pth`), `scaler.pkl`, `label_encoder_attacks.pkl`, and `ids/app.py` were downloaded from an external **Hugging Face repository**; exact training hyperparameters and train/test split indices are unknown. **IEEE paper disclosure required:** report CICIDS2017 offline metrics as evaluation on the full provided CSVs using the external pretrained weights (do **not** claim performance on a verified unseen test split).

## Outputs
- `phase2/eval_cicids.py`
- `phase2/results/cicids_predictions.csv`
  - Columns: `source_file`, `row_index`, `true_label_raw`, `true_label_mapped`, `is_mapped`, `stage1_pred_binary`, `stage1_prob_attack`, `stage1_confidence`, `pred_label`, `pred_confidence`, `binary_true` (`0`/`1` when mapped)
- `phase2/results/cicids_metrics.json`
  - Metadata: input path, files evaluated, total rows, mapped rows, unmapped rows, `unmapped_label_counts`, encoder classes, feature column check, device used, batch size, timestamp, software note (whether `Destination Port` mismatch occurred if any).
  - Binary (Stage 1: `BENIGN` vs `ATTACK`) metrics: accuracy, precision, recall, F1, confusion matrix.
  - Multi-class (15-class: `BENIGN` + 14 attacks, evaluated on mapped rows): accuracy, macro-F1, weighted-F1, per-class precision/recall/F1/support, confusion matrix with ordered class labels.
  - Explicit Stage 2 diagnostic (attack-only accuracy on true-attack rows that passed Stage 1, plus false negatives from Stage 1).
- `phase2/results/cicids_confusion_matrix.png` (normalized or annotated readable heatmap saved via `matplotlib` without requiring a GUI backend — `Agg`). Optionally a second binary confusion matrix PNG if helpful, or keep one clean multi-class PNG matching the prompt.

## Implementation Steps
1. **CLI interface (`argparse`):**
   - `--data-path` (required or defaults to `ids/data/` after user confirmation; accepts either a single CSV file or a directory of `*.csv` files).
   - `--output-dir` (default: `phase2/results`).
   - `--models-dir` (default: `ids/models`).
   - `--batch-size` (default: `4096`) to run PyTorch inference efficiently on CPU without exhausting RAM on all ~2.8M rows.
   - `--limit-per-file` (optional, default `None`) strictly for smoke-testing script wiring — warn clearly if used so partial runs are never mistaken for full evaluation results.
2. **Import/mirror `ids/app.py` model & preprocessing verbatim:**
   - Import `CNN1D_Binary`, `CNN1D_Attack`, and `preprocess` logic from `ids/app.py` (or reuse via exact shared code — remember importing `ids/app.py` loads models relative to CWD `"models/..."`, so either `os.chdir` carefully or mirror `CNN1D_Binary`/`CNN1D_Attack`/`preprocess` verbatim and document equality).
   - Note: **Mirroring `CNN1D_Binary`, `CNN1D_Attack`, and `preprocess` verbatim** inside `eval_cicids.py` avoids triggering `ids/app.py`'s module-level relative-path loads and lets us run batched tensor inference cleanly. Verify single-row outputs match `ids/app.py`'s `/predict` output on a smoke test!
3. **Encoding & label mapping (NO silent drops):**
   - Read CSVs with `encoding="utf-8"` and fallback to `encoding="cp1252"` / `encoding="latin1"` (record which encoding was used per file).
   - Strip whitespace on column names and raw `Label` values (`raw = str(val).strip()`).
   - Build exact target label set: `{"BENIGN"} | set(label_encoder.classes_)`.
   - Normalize **only** well-known encoding artifacts (e.g., `–` / `\x96` / `â€“` / `-` vs `\ufffd` in `Web Attack *`), **explicitly logging any normalization mapping used in `cicids_metrics.json`**. Never drop unmapped labels silently: keep them in `cicids_predictions.csv` with `is_mapped=False`, print exact counts, and save `unmapped_label_counts` in `cicids_metrics.json`.
   - Also check for empty/NaN labels and report them explicitly under `unmapped_label_counts` (e.g., `"<MISSING>"`).
4. **Batched two-stage inference:**
   - Run `scaler.transform(X)` -> `torch.tensor(..., dtype=torch.float32)`.
   - Stage 1: run `binary_model` in `torch.no_grad()` batches -> softmax probabilities + `argmax`.
   - Stage 2: run `attack_model` in batches **for rows where `binary_prediction == 1`** (same routing as `ids/app.py`). Assign `BENIGN` when `binary_prediction == 0`.
5. **Metrics & plotting:**
   - Use `sklearn.metrics`: `accuracy_score`, `precision_recall_fscore_support`, `f1_score(..., average="macro")`, `classification_report(..., output_dict=True, zero_division=0)`, `confusion_matrix`.
   - Save confusion matrix PNG using `matplotlib` (`Agg` backend) with clear axis labels, readable font size, and integer counts (or count + row %).
   - Print a concise console summary (total rows, mapped vs unmapped, accuracy, macro-F1, unmapped labels list).
6. **Prevent overwriting raw outputs silently:**
   - Confirm or add a `--overwrite` flag (default refuse to overwrite existing `cicids_predictions.csv` so raw results aren't accidentally clobbered — respecting *"Never edit raw result files after they are written"*).

## Verification Plan
- Run a quick smoke test (`--limit-per-file 200`) into a temp/scratch dir to confirm:
  - CSV loads without error, encoding check works.
  - All 78 columns match `ids/app.py`'s expected feature order.
  - Output CSV, JSON, and PNG are generated cleanly and contain exact measured values.
  - Spot-check 3–5 rows against `ids/app.py`'s preprocessing/model logic for identical probabilities/predictions.
- Do **not** run full evaluation silently unless requested, or let the user run the full command (takes several minutes on CPU for ~2.8M rows) and record exact command in `phase2/README.md`.

## Decisions Confirmed by User
- Normalize `Web Attack` label encoding variants (dash / `\x96` / `\ufffd`) explicitly and log every normalization rule in `cicids_metrics.json` (still report any truly unmapped labels without silently dropping them).
- Run offline evaluation via **terminal (`eval_cicids.py`)**, not through the web frontend.
- Still to confirm when starting Task 2: default `--data-path` (`ids/data/` has all 8 `*.pcap_ISCX.csv` files).
