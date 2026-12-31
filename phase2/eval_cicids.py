#!/usr/bin/env python3
"""
AI-NIDS Phase 2 — Task 2: CICIDS2017 Offline Evaluation

Loads CICIDS2017 CSV file(s), applies the exact same saved StandardScaler and
two-stage 1D-CNN used by ids/app.py, saves per-row true labels and predictions
to phase2/results/cicids_predictions.csv, computes scikit-learn metrics into
phase2/results/cicids_metrics.json, and renders a confusion matrix PNG.

Model provenance note:
    The pretrained weights (cnn1d_binary.pth, cnn1d_attacks_only.pth),
    scaler.pkl, label_encoder_attacks.pkl, and ids/app.py originate from an
    external Hugging Face repository whose exact training split indices are
    unknown. Report metrics accordingly (do not claim verified unseen test-set
    performance without split provenance).
"""

import argparse
import csv
import json
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
)


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA_PATH = PROJECT_ROOT / "ids" / "data"
DEFAULT_MODELS_DIR = PROJECT_ROOT / "ids" / "models"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "phase2" / "results"
CONFIG_PATH = PROJECT_ROOT / "phase2" / "config.json"


# ============================================================
# MODEL DEFINITIONS (mirrored verbatim from ids/app.py)
# ============================================================

class CNN1D_Binary(nn.Module):
    def __init__(self):
        super().__init__()

        self.features = nn.Sequential(
            nn.Conv1d(1, 64, 3, padding=1),
            nn.BatchNorm1d(64),
            nn.ReLU(),

            nn.Conv1d(64, 64, 3, padding=1),
            nn.BatchNorm1d(64),
            nn.ReLU(),

            nn.MaxPool1d(2),
            nn.Dropout(0.2),

            nn.Conv1d(64, 128, 3, padding=1),
            nn.BatchNorm1d(128),
            nn.ReLU(),

            nn.Conv1d(128, 128, 3, padding=1),
            nn.BatchNorm1d(128),
            nn.ReLU(),

            nn.MaxPool1d(2),
            nn.Dropout(0.3),

            nn.Conv1d(128, 256, 3, padding=1),
            nn.BatchNorm1d(256),
            nn.ReLU(),

            nn.AdaptiveAvgPool1d(1),
            nn.Dropout(0.3),
        )

        self.classifier = nn.Sequential(
            nn.Flatten(),
            nn.Linear(256, 128),
            nn.BatchNorm1d(128),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(128, 2),
        )

    def forward(self, x):
        return self.classifier(self.features(x.unsqueeze(1)))


class CNN1D_Attack(nn.Module):
    def __init__(self, num_classes):
        super().__init__()

        self.features = nn.Sequential(
            nn.Conv1d(1, 64, 3, padding=1),
            nn.BatchNorm1d(64),
            nn.ReLU(),

            nn.Conv1d(64, 64, 3, padding=1),
            nn.BatchNorm1d(64),
            nn.ReLU(),

            nn.MaxPool1d(2),
            nn.Dropout(0.2),

            nn.Conv1d(64, 128, 3, padding=1),
            nn.BatchNorm1d(128),
            nn.ReLU(),

            nn.Conv1d(128, 128, 3, padding=1),
            nn.BatchNorm1d(128),
            nn.ReLU(),

            nn.MaxPool1d(2),
            nn.Dropout(0.3),

            nn.Conv1d(128, 256, 3, padding=1),
            nn.BatchNorm1d(256),
            nn.ReLU(),

            nn.Conv1d(256, 256, 3, padding=1),
            nn.BatchNorm1d(256),
            nn.ReLU(),

            nn.AdaptiveAvgPool1d(1),
            nn.Dropout(0.3),
        )

        self.classifier = nn.Sequential(
            nn.Flatten(),

            nn.Linear(256, 256),
            nn.BatchNorm1d(256),
            nn.ReLU(),
            nn.Dropout(0.4),

            nn.Linear(256, 128),
            nn.BatchNorm1d(128),
            nn.ReLU(),
            nn.Dropout(0.3),

            nn.Linear(128, num_classes),
        )

    def forward(self, x):
        return self.classifier(self.features(x.unsqueeze(1)))


# ============================================================
# PREPROCESSING (mirrored verbatim from ids/app.py)
# ============================================================

COLS_TO_DROP = [
    "Flow ID",
    "Src IP",
    "Src Port",
    "Dst IP",
    "Dst Port",
    "Protocol",
    "Timestamp",
    "Label",
]

RENAME_DICT = {
    "Tot Fwd Pkts": "Total Fwd Packets",
    "Tot Bwd Pkts": "Total Backward Packets",
    "TotLen Fwd Pkts": "Total Length of Fwd Packets",
    "TotLen Bwd Pkts": "Total Length of Bwd Packets",
    "Fwd Pkt Len Max": "Fwd Packet Length Max",
    "Fwd Pkt Len Min": "Fwd Packet Length Min",
    "Fwd Pkt Len Mean": "Fwd Packet Length Mean",
    "Fwd Pkt Len Std": "Fwd Packet Length Std",
    "Bwd Pkt Len Max": "Bwd Packet Length Max",
    "Fwd Header Len": "Fwd Header Length",
    "Bwd Header Len": "Bwd Header Length",
    "Fwd Pkts/s": "Fwd Packets/s",
    "Bwd Pkts/s": "Bwd Packets/s",
    "Pkt Len Min": "Min Packet Length",
    "Pkt Len Max": "Max Packet Length",
    "Pkt Len Mean": "Packet Length Mean",
    "Pkt Len Std": "Packet Length Std",
    "Pkt Len Var": "Packet Length Variance",
    "FIN Flag Cnt": "FIN Flag Count",
    "SYN Flag Cnt": "SYN Flag Count",
    "RST Flag Cnt": "RST Flag Count",
    "PSH Flag Cnt": "PSH Flag Count",
    "ACK Flag Cnt": "ACK Flag Count",
    "URG Flag Cnt": "URG Flag Count",
    "Pkt Size Avg": "Average Packet Size",
    "Fwd Seg Size Avg": "Avg Fwd Segment Size",
    "Bwd Seg Size Avg": "Avg Bwd Segment Size",
    "Fwd Byts/b Avg": "Fwd Avg Bytes/Bulk",
    "Fwd Pkts/b Avg": "Fwd Avg Packets/Bulk",
    "Fwd Blk Rate Avg": "Fwd Avg Bulk Rate",
    "Bwd Byts/b Avg": "Bwd Avg Bytes/Bulk",
    "Bwd Pkts/b Avg": "Bwd Avg Packets/Bulk",
    "Bwd Blk Rate Avg": "Bwd Avg Bulk Rate",
    "Subflow Fwd Pkts": "Subflow Fwd Packets",
    "Subflow Bwd Pkts": "Subflow Bwd Packets",
    "Init Fwd Win Byts": "Init_Win_bytes_forward",
    "Init Bwd Win Byts": "Init_Win_bytes_backward",
    "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
}

EXPECTED_FEATURE_COLUMNS = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Header Length.1",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]


def load_round_decimals() -> int:
    if CONFIG_PATH.exists():
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                return int(json.load(f)["ml_and_confidence"]["confidence_round_decimals"])
        except Exception:
            pass
    return 4


def preprocess_features(df: pd.DataFrame, scaler):
    """Apply exact ids/app.py preprocessing and return (X_scaled, feature_cols_used)."""
    work = df.copy()
    work.columns = work.columns.str.strip()

    drop_cols = [c for c in COLS_TO_DROP if c in work.columns]
    if drop_cols:
        work = work.drop(columns=drop_cols)

    work = work.rename(columns=RENAME_DICT)
    work = work.select_dtypes(include=[np.number])
    work = work.replace([np.inf, -np.inf], np.nan).fillna(0.0)

    if hasattr(scaler, "feature_names_in_"):
        for col in scaler.feature_names_in_:
            if col not in work.columns:
                work[col] = 0.0
        work = work[scaler.feature_names_in_]
    else:
        while work.shape[1] < 78:
            work[f"missing_{work.shape[1]}"] = 0.0
        work = work.iloc[:, :78]

    cols_used = list(work.columns)
    X_scaled = scaler.transform(work.values)
    return X_scaled, cols_used


# ============================================================
# LABEL NORMALIZATION (explicit & logged; never silent drops)
# ============================================================

def _canonical_key(label: str) -> str:
    """
    Collapse known dash/replacement-character encoding variants and repeated
    whitespace solely to match Web Attack labels across CSV encodings.
    """
    s = label.strip()
    # Replace common dash / mojibake / replacement artifacts with ASCII hyphen
    s = s.replace("\u00e2\u20ac\u201c", "-")  # UTF-8 en-dash decoded as cp1252
    s = s.replace("\u2013", "-")              # en-dash
    s = s.replace("\u2014", "-")              # em-dash
    s = s.replace("\x96", "-")                # cp1252 en-dash byte
    s = s.replace("\ufffd", "-")              # Unicode replacement char
    s = re.sub(r"\s*-\s*", " - ", s)
    s = re.sub(r"\s+", " ", s)
    return s.lower()


def build_label_mapper(encoder_classes):
    exact_classes = {"BENIGN"} | {str(c) for c in encoder_classes}
    canonical_map = {}
    collisions = []
    for cls in sorted(exact_classes):
        key = _canonical_key(cls)
        if key in canonical_map and canonical_map[key] != cls:
            collisions.append((key, canonical_map[key], cls))
        canonical_map[key] = cls
    if collisions:
        raise ValueError(f"Canonical label collision in encoder classes: {collisions}")
    return exact_classes, canonical_map


def map_label(raw_value, exact_classes, canonical_map, normalization_counts, unmapped_counts):
    """Return (raw_str, mapped_str_or_empty, is_mapped_bool)."""
    if raw_value is None or (isinstance(raw_value, float) and np.isnan(raw_value)):
        unmapped_counts["<MISSING>"] += 1
        return "<MISSING>", "", False

    raw_str = str(raw_value).strip()
    if raw_str == "" or raw_str.lower() == "nan":
        unmapped_counts["<MISSING>"] += 1
        return "<MISSING>", "", False

    if raw_str in exact_classes:
        return raw_str, raw_str, True

    canon_key = _canonical_key(raw_str)
    if canon_key in canonical_map:
        mapped = canonical_map[canon_key]
        normalization_counts[f"{raw_str!r} -> {mapped!r}"] += 1
        return raw_str, mapped, True

    unmapped_counts[raw_str] += 1
    return raw_str, "", False


def display_label(label: str) -> str:
    """Readable label for PNG plot axes (avoids missing glyph boxes for U+FFFD)."""
    return label.replace("\ufffd", "-")


# ============================================================
# FILE LOADING & INFERENCE
# ============================================================

def discover_csv_files(data_path: Path):
    if data_path.is_file():
        if data_path.suffix.lower() != ".csv":
            raise ValueError(f"Input file is not a CSV: {data_path}")
        return [data_path]
    if data_path.is_dir():
        files = sorted(data_path.glob("*.csv"))
        if not files:
            raise FileNotFoundError(f"No *.csv files found in {data_path}")
        return files
    raise FileNotFoundError(f"Data path does not exist: {data_path}")


def detect_encoding(csv_path: Path) -> str:
    for enc in ("utf-8", "cp1252", "latin1"):
        try:
            with open(csv_path, "r", encoding=enc) as f:
                f.read(65536)
            return enc
        except UnicodeDecodeError:
            continue
    return "latin1"


def load_models(models_dir: Path, device: torch.device):
    scaler = joblib.load(models_dir / "scaler.pkl")
    label_encoder = joblib.load(models_dir / "label_encoder_attacks.pkl")

    binary_model = CNN1D_Binary().to(device)
    binary_model.load_state_dict(
        torch.load(models_dir / "cnn1d_binary.pth", map_location=device, weights_only=True)
    )
    binary_model.eval()

    attack_model = CNN1D_Attack(len(label_encoder.classes_)).to(device)
    attack_model.load_state_dict(
        torch.load(models_dir / "cnn1d_attacks_only.pth", map_location=device, weights_only=True)
    )
    attack_model.eval()

    return scaler, label_encoder, binary_model, attack_model


@torch.no_grad()
def predict_batch(X_scaled: np.ndarray, binary_model, attack_model, encoder_classes, device, batch_size, round_decimals):
    n = X_scaled.shape[0]
    stage1_pred = np.zeros(n, dtype=np.int64)
    stage1_prob_attack = np.zeros(n, dtype=np.float32)
    stage1_conf = np.zeros(n, dtype=np.float32)
    pred_labels = np.full(n, "BENIGN", dtype=object)
    pred_conf = np.zeros(n, dtype=np.float32)

    X_all = torch.tensor(X_scaled, dtype=torch.float32)

    # Stage 1: Binary CNN (BENIGN vs ATTACK)
    for start in range(0, n, batch_size):
        end = min(start + batch_size, n)
        xb = X_all[start:end].to(device)
        out = binary_model(xb)
        probs = torch.softmax(out, dim=1).cpu().numpy()
        preds = np.argmax(probs, axis=1)

        stage1_pred[start:end] = preds
        stage1_prob_attack[start:end] = np.round(probs[:, 1], round_decimals)
        stage1_conf[start:end] = np.round(probs[np.arange(end - start), preds], round_decimals)
        pred_conf[start:end] = np.round(probs[:, 0], round_decimals)

    # Stage 2: Multi-class Attack CNN (only rows flagged as attack by Stage 1)
    attack_indices = np.flatnonzero(stage1_pred == 1)
    if len(attack_indices) > 0:
        for start in range(0, len(attack_indices), batch_size):
            idx_slice = attack_indices[start:start + batch_size]
            xb = X_all[idx_slice].to(device)
            out = attack_model(xb)
            probs = torch.softmax(out, dim=1).cpu().numpy()
            preds = np.argmax(probs, axis=1)

            for local_i, global_i in enumerate(idx_slice):
                cls_idx = preds[local_i]
                pred_labels[global_i] = str(encoder_classes[cls_idx])
                pred_conf[global_i] = round(float(probs[local_i, cls_idx]), round_decimals)

    return stage1_pred, stage1_prob_attack, stage1_conf, pred_labels, pred_conf


# ============================================================
# PLOTTING
# ============================================================

def save_confusion_matrix_png(cm: np.ndarray, labels, output_path: Path, title: str):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    readable_labels = [display_label(l) for l in labels]
    row_sums = cm.sum(axis=1, keepdims=True)
    with np.errstate(divide="ignore", invalid="ignore"):
        cm_norm = np.where(row_sums > 0, cm / row_sums, 0.0)

    n = len(labels)
    fig_size = max(10, int(n * 0.85))
    fig, ax = plt.subplots(figsize=(fig_size, fig_size * 0.88))

    im = ax.imshow(cm_norm, interpolation="nearest", cmap="Blues", vmin=0.0, vmax=1.0)
    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.set_label("Row-normalized recall", fontsize=10)

    ax.set_xticks(np.arange(n))
    ax.set_yticks(np.arange(n))
    ax.set_xticklabels(readable_labels, rotation=45, ha="right", fontsize=8.5)
    ax.set_yticklabels(readable_labels, fontsize=8.5)
    ax.set_xlabel("Predicted label", fontsize=11, labelpad=10)
    ax.set_ylabel("True label", fontsize=11, labelpad=10)
    ax.set_title(title, fontsize=12, pad=14)

    for i in range(n):
        for j in range(n):
            count = int(cm[i, j])
            if count > 0:
                val_norm = cm_norm[i, j]
                txt_color = "white" if val_norm >= 0.5 else "black"
                ax.text(
                    j,
                    i,
                    f"{count:,}",
                    ha="center",
                    va="center",
                    color=txt_color,
                    fontsize=6.5 if n > 10 else 9,
                )

    fig.tight_layout()
    fig.savefig(output_path, dpi=200)
    plt.close(fig)


# ============================================================
# MAIN
# ============================================================

def parse_args():
    parser = argparse.ArgumentParser(
        description="Evaluate AI-NIDS saved scaler + two-stage 1D-CNN on CICIDS2017 CSVs."
    )
    parser.add_argument(
        "--data-path",
        type=Path,
        default=DEFAULT_DATA_PATH,
        help="Path to a CICIDS2017 CSV file or directory containing *.csv files (default: ids/data).",
    )
    parser.add_argument(
        "--models-dir",
        type=Path,
        default=DEFAULT_MODELS_DIR,
        help="Directory with cnn1d_binary.pth, cnn1d_attacks_only.pth, scaler.pkl, label_encoder_attacks.pkl.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help="Output directory for predictions CSV, metrics JSON, and confusion matrix PNG.",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=1024,
        help="Batch size for PyTorch inference (default: 1024; measured fastest on local CPU).",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=100000,
        help="Rows read per CSV chunk to limit peak memory (default: 100000).",
    )
    parser.add_argument(
        "--limit-per-file",
        type=int,
        default=None,
        help="Optional row cap per CSV file for smoke testing only.",
    )
    parser.add_argument(
        "--device",
        type=str,
        default="cpu",
        help="PyTorch device (default: cpu).",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting existing result files in --output-dir.",
    )
    parser.add_argument(
        "--no-plot",
        action="store_true",
        help="Skip saving the confusion matrix PNG (useful if matplotlib is unavailable).",
    )
    parser.add_argument(
        "--plot-from-metrics",
        type=Path,
        default=None,
        help="Render cicids_confusion_matrix.png directly from an existing cicids_metrics.json without re-running inference.",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Resume from completed per-file checkpoints in <output-dir>/checkpoints/ (skip already-finished CSVs).",
    )
    parser.add_argument(
        "--max-files",
        type=int,
        default=None,
        help="Process at most N unfinished CSV files in this run, then stop cleanly with saved checkpoints.",
    )
    parser.add_argument(
        "--only-file",
        action="append",
        default=None,
        help="Process only the specified CSV filename(s) (repeatable). Merges once all CSVs in --data-path finish.",
    )
    return parser.parse_args()


def _has_matplotlib() -> bool:
    import importlib.util
    return importlib.util.find_spec("matplotlib") is not None


def _checkpoint_paths(checkpoint_dir: Path, csv_name: str):
    return (
        checkpoint_dir / f"{csv_name}.part.csv",
        checkpoint_dir / f"{csv_name}.csv",
        checkpoint_dir / f"{csv_name}.done.json",
    )


def _load_valid_checkpoint(checkpoint_dir: Path, csv_name: str, expected_limit):
    _, done_csv, done_json = _checkpoint_paths(checkpoint_dir, csv_name)
    if not (done_csv.exists() and done_json.exists()):
        return None
    with open(done_json, "r", encoding="utf-8") as f:
        meta = json.load(f)
    if meta.get("limit_per_file") != expected_limit:
        raise ValueError(
            f"Checkpoint {done_json.name} has limit_per_file={meta.get('limit_per_file')}, "
            f"which does not match current limit_per_file={expected_limit}. "
            "Use a different --output-dir or pass --overwrite without --resume."
        )
    return meta


def _write_json_atomic(path: Path, payload: dict):
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def main():
    args = parse_args()

    # Fast plot-only mode from existing metrics JSON
    if args.plot_from_metrics is not None:
        if not _has_matplotlib():
            print(
                "[ERROR] matplotlib is not installed in this Python environment.\n"
                "Install it first (e.g., pip install matplotlib) and re-run --plot-from-metrics.",
                file=sys.stderr,
            )
            sys.exit(1)
        with open(args.plot_from_metrics, "r", encoding="utf-8") as f:
            metrics_data = json.load(f)
        mc = metrics_data["multiclass_metrics"]
        meta = metrics_data["metadata"]
        cm = np.array(mc["confusion_matrix"], dtype=np.int64)
        labels = mc["labels"]
        args.output_dir.mkdir(parents=True, exist_ok=True)
        cm_png_path = args.output_dir / "cicids_confusion_matrix.png"
        if cm_png_path.exists() and not args.overwrite:
            print(
                f"[ERROR] Output file already exists: {cm_png_path}\n"
                "Pass --overwrite or choose a different --output-dir.",
                file=sys.stderr,
            )
            sys.exit(2)
        title = (
            "CICIDS2017 Two-Stage 1D-CNN Confusion Matrix "
            f"(N={meta['mapped_rows']:,} mapped rows"
            + (", PARTIAL SMOKE TEST)" if meta.get("is_partial_run") else ")")
        )
        save_confusion_matrix_png(cm, labels, cm_png_path, title)
        print(f"Confusion Matrix PNG saved: {cm_png_path}")
        return

    started = time.time()

    csv_files = discover_csv_files(args.data_path)
    args.output_dir.mkdir(parents=True, exist_ok=True)

    preds_path = args.output_dir / "cicids_predictions.csv"
    metrics_path = args.output_dir / "cicids_metrics.json"
    cm_png_path = args.output_dir / "cicids_confusion_matrix.png"
    checkpoint_dir = args.output_dir / "checkpoints"
    checkpoint_dir.mkdir(parents=True, exist_ok=True)

    check_paths = [preds_path, metrics_path]
    if not args.no_plot:
        check_paths.append(cm_png_path)
    for p in check_paths:
        if p.exists() and not args.overwrite:
            print(
                f"[ERROR] Output file already exists: {p}\n"
                "Refusing to overwrite raw evaluation results. "
                "Use a different --output-dir or pass --overwrite explicitly.",
                file=sys.stderr,
            )
            sys.exit(2)

    if args.only_file:
        requested = set(args.only_file)
        available = {p.name for p in csv_files}
        unknown = sorted(requested - available)
        if unknown:
            print(f"[ERROR] --only-file name(s) not found in {args.data_path}: {unknown}", file=sys.stderr)
            sys.exit(2)
    else:
        requested = None

    if args.max_files is not None and args.max_files < 1:
        print("[ERROR] --max-files must be >= 1.", file=sys.stderr)
        sys.exit(2)

    matplotlib_ok = (not args.no_plot) and _has_matplotlib()
    if (not args.no_plot) and (not matplotlib_ok):
        print(
            "[WARN] matplotlib is not installed; predictions CSV and metrics JSON will still be saved.\n"
            "       Later, install matplotlib and run:\n"
            f"       python phase2/eval_cicids.py --plot-from-metrics {metrics_path} --output-dir {args.output_dir}"
        )

    device = torch.device(args.device)
    round_decimals = load_round_decimals()
    scaler, label_encoder, binary_model, attack_model = load_models(args.models_dir, device)
    encoder_classes = [str(c) for c in label_encoder.classes_]
    exact_classes, canonical_map = build_label_mapper(encoder_classes)
    ordered_classes = ["BENIGN"] + encoder_classes

    print("=" * 72)
    print("AI-NIDS PHASE 2 — CICIDS2017 OFFLINE EVALUATION")
    print("=" * 72)
    print(f"Data path        : {args.data_path}")
    print(f"CSV files found  : {len(csv_files)}")
    print(f"Checkpoints dir  : {checkpoint_dir}")
    print(f"Resume mode      : {args.resume} | max_files={args.max_files} | only_file={args.only_file}")
    print(f"Models dir       : {args.models_dir}")
    print(f"Scaler features  : {getattr(scaler, 'n_features_in_', 'unknown')} "
          f"(has feature_names_in_={hasattr(scaler, 'feature_names_in_')})")
    print(f"Attack classes   : {len(encoder_classes)}")
    print(f"Device           : {device} | batch_size={args.batch_size} | chunk_size={args.chunk_size}")
    if args.limit_per_file is not None:
        print(f"WARNING          : --limit-per-file={args.limit_per_file} (PARTIAL SMOKE TEST ONLY)")
    print("=" * 72)

    pred_fields = [
        "source_file",
        "row_index",
        "true_label_raw",
        "true_label_mapped",
        "is_mapped",
        "binary_true",
        "stage1_pred_binary",
        "stage1_prob_attack",
        "stage1_confidence",
        "pred_label",
        "pred_confidence",
    ]

    newly_processed_files = 0
    resumed_files = 0
    checkpoint_metas = {}

    for file_idx, csv_path in enumerate(csv_files, start=1):
        # Check existing checkpoint when resuming (or for files not selected by --only-file)
        should_check_existing = args.resume or (requested is not None and csv_path.name not in requested)
        if should_check_existing:
            try:
                existing = _load_valid_checkpoint(checkpoint_dir, csv_path.name, args.limit_per_file)
            except ValueError as err:
                print(f"[ERROR] {err}", file=sys.stderr)
                sys.exit(2)
            if existing is not None:
                checkpoint_metas[csv_path.name] = existing
                if args.resume and (requested is None or csv_path.name in requested):
                    resumed_files += 1
                    print(
                        f"\n[{file_idx}/{len(csv_files)}] SKIP (checkpoint complete): {csv_path.name} "
                        f"({existing['rows']:,} rows)"
                    )
                    continue
                if requested is not None and csv_path.name not in requested:
                    continue

        if requested is not None and csv_path.name not in requested:
            continue

        if args.max_files is not None and newly_processed_files >= args.max_files:
            print(f"\n[STOP] Reached --max-files={args.max_files} for this run.")
            continue

        part_csv, done_csv, done_json = _checkpoint_paths(checkpoint_dir, csv_path.name)
        if part_csv.exists():
            part_csv.unlink()
        if not args.resume:
            if done_csv.exists():
                done_csv.unlink()
            if done_json.exists():
                done_json.unlink()

        t_file = time.time()
        enc = detect_encoding(csv_path)
        file_rows = 0
        file_mapped = 0
        file_unmapped = 0
        file_norm_counts = Counter()
        file_unmapped_counts = Counter()
        cols_match_expected = None
        column_mismatch_note = None

        read_kwargs = {
            "encoding": enc,
            "chunksize": args.chunk_size,
            "low_memory": False,
        }
        if args.limit_per_file is not None:
            read_kwargs["nrows"] = args.limit_per_file

        print(f"\n[{file_idx}/{len(csv_files)}] Processing {csv_path.name} (encoding={enc})...")

        with open(part_csv, "w", newline="", encoding="utf-8") as fout:
            writer = csv.writer(fout)
            writer.writerow(pred_fields)

            reader = pd.read_csv(csv_path, **read_kwargs)
            row_offset = 0

            for chunk in reader:
                chunk.columns = chunk.columns.str.strip()
                if row_offset == 0 and "Label" not in chunk.columns:
                    raise ValueError(f"'Label' column missing in {csv_path}")

                X_scaled, cols_used = preprocess_features(chunk, scaler)
                if cols_match_expected is None:
                    cols_match_expected = cols_used == EXPECTED_FEATURE_COLUMNS
                    if not cols_match_expected:
                        diffs = [
                            (i, EXPECTED_FEATURE_COLUMNS[i] if i < len(EXPECTED_FEATURE_COLUMNS) else "<EXTRA>", cols_used[i])
                            for i in range(len(cols_used))
                            if i >= len(EXPECTED_FEATURE_COLUMNS) or cols_used[i] != EXPECTED_FEATURE_COLUMNS[i]
                        ]
                        column_mismatch_note = (
                            f"{len(diffs)} positional differences vs ids/app.py FEATURE_COLUMNS "
                            f"(first 5: {diffs[:5]})"
                        )
                        print(f"  [WARN] Feature column mismatch: {column_mismatch_note}")

                s1_pred, s1_prob_atk, s1_conf, pred_labels, pred_conf = predict_batch(
                    X_scaled, binary_model, attack_model, encoder_classes, device, args.batch_size, round_decimals
                )

                raw_labels = chunk["Label"].tolist()
                rows_to_write = []

                for i, raw_val in enumerate(raw_labels):
                    raw_str, mapped_str, is_mapped = map_label(
                        raw_val, exact_classes, canonical_map, file_norm_counts, file_unmapped_counts
                    )
                    if is_mapped:
                        b_true = 0 if mapped_str == "BENIGN" else 1
                        file_mapped += 1
                    else:
                        b_true = ""
                        file_unmapped += 1

                    rows_to_write.append([
                        csv_path.name,
                        row_offset + i,
                        raw_str,
                        mapped_str,
                        "True" if is_mapped else "False",
                        b_true,
                        int(s1_pred[i]),
                        float(s1_prob_atk[i]),
                        float(s1_conf[i]),
                        str(pred_labels[i]),
                        float(pred_conf[i]),
                    ])

                writer.writerows(rows_to_write)
                chunk_len = len(raw_labels)
                row_offset += chunk_len
                file_rows += chunk_len
                print(
                    f"    ... {file_rows:,} rows processed in {csv_path.name} "
                    f"(elapsed {time.time() - t_file:.1f}s)",
                    flush=True,
                )

        elapsed_file = round(time.time() - t_file, 2)
        os.replace(part_csv, done_csv)
        meta = {
            "file": csv_path.name,
            "encoding": enc,
            "rows": file_rows,
            "mapped_rows": file_mapped,
            "unmapped_rows": file_unmapped,
            "feature_columns_match_app_py": bool(cols_match_expected),
            "feature_column_note": column_mismatch_note,
            "unmapped_label_counts": dict(file_unmapped_counts),
            "label_normalization_applied": dict(file_norm_counts),
            "elapsed_seconds": elapsed_file,
            "limit_per_file": args.limit_per_file,
            "batch_size": args.batch_size,
            "completed_at": datetime.now().isoformat(timespec="seconds"),
        }
        _write_json_atomic(done_json, meta)
        checkpoint_metas[csv_path.name] = meta
        newly_processed_files += 1
        print(
            f"  CHECKPOINT SAVED: {csv_path.name} — {file_rows:,} rows "
            f"(mapped={file_mapped:,}, unmapped={file_unmapped:,}) in {elapsed_file:.2f}s"
        )

    # Check whether ALL CSV files in --data-path now have completed checkpoints
    pending_files = [p.name for p in csv_files if p.name not in checkpoint_metas]
    if pending_files:
        done_count = len(csv_files) - len(pending_files)
        print("\n" + "=" * 72)
        print(f"PARTIAL PROGRESS SAVED: {done_count}/{len(csv_files)} files complete")
        print("=" * 72)
        for p in csv_files:
            tag = "[DONE]   " if p.name in checkpoint_metas else "[PENDING]"
            print(f"  {tag} {p.name}")
        print("-" * 72)
        print("To continue and finish merging final metrics, run again with --resume:")
        print(
            f"  ids\\.venv\\Scripts\\python.exe phase2\\eval_cicids.py "
            f"--data-path {args.data_path} --output-dir {args.output_dir} --resume"
        )
        print("=" * 72)
        return

    # ============================================================
    # MERGE CHECKPOINTS INTO FINAL cicids_predictions.csv
    # ============================================================
    print("\n" + "=" * 72)
    print(f"All {len(csv_files)} CSV files complete! Merging checkpoints and computing metrics...")
    print("=" * 72)

    normalization_counts = Counter()
    unmapped_counts = Counter()
    file_summaries = []
    y_true_mapped = []
    y_pred_mapped = []
    bin_true_mapped = []
    bin_pred_mapped = []
    total_rows = 0
    mapped_rows = 0
    unmapped_rows = 0

    merged_part = preds_path.with_suffix(".csv.part")
    with open(merged_part, "w", newline="", encoding="utf-8") as fout:
        writer = csv.writer(fout)
        writer.writerow(pred_fields)

        for csv_path in csv_files:
            meta = checkpoint_metas[csv_path.name]
            total_rows += meta["rows"]
            mapped_rows += meta["mapped_rows"]
            unmapped_rows += meta["unmapped_rows"]
            unmapped_counts.update(meta.get("unmapped_label_counts", {}))
            normalization_counts.update(meta.get("label_normalization_applied", {}))
            file_summaries.append({
                "file": meta["file"],
                "encoding": meta["encoding"],
                "rows": meta["rows"],
                "mapped_rows": meta["mapped_rows"],
                "unmapped_rows": meta["unmapped_rows"],
                "feature_columns_match_app_py": meta["feature_columns_match_app_py"],
                "feature_column_note": meta["feature_column_note"],
                "elapsed_seconds": meta["elapsed_seconds"],
                "completed_at": meta.get("completed_at"),
            })

            _, done_csv, _ = _checkpoint_paths(checkpoint_dir, csv_path.name)
            with open(done_csv, "r", newline="", encoding="utf-8") as fin:
                reader = csv.reader(fin)
                header = next(reader, None)
                if header != pred_fields:
                    raise ValueError(f"Unexpected header in checkpoint {done_csv}: {header}")
                for row in reader:
                    writer.writerow(row)
                    if row[4] == "True":
                        y_true_mapped.append(row[3])
                        y_pred_mapped.append(row[9])
                        bin_true_mapped.append(int(row[5]))
                        bin_pred_mapped.append(int(row[6]))

    os.replace(merged_part, preds_path)

    if mapped_rows == 0:
        print("[ERROR] Zero rows could be mapped to model classes. No metrics computed.", file=sys.stderr)
        sys.exit(1)

    # ============================================================
    # METRICS (scikit-learn)
    # ============================================================
    bin_true_arr = np.array(bin_true_mapped, dtype=np.int64)
    bin_pred_arr = np.array(bin_pred_mapped, dtype=np.int64)
    bin_acc = float(accuracy_score(bin_true_arr, bin_pred_arr))
    bin_p, bin_r, bin_f1, _ = precision_recall_fscore_support(
        bin_true_arr, bin_pred_arr, average="binary", zero_division=0
    )
    bin_macro_f1 = float(f1_score(bin_true_arr, bin_pred_arr, average="macro", zero_division=0))
    bin_cm = confusion_matrix(bin_true_arr, bin_pred_arr, labels=[0, 1])

    mc_acc = float(accuracy_score(y_true_mapped, y_pred_mapped))
    mc_macro_f1 = float(f1_score(y_true_mapped, y_pred_mapped, labels=ordered_classes, average="macro", zero_division=0))
    mc_weighted_f1 = float(f1_score(y_true_mapped, y_pred_mapped, labels=ordered_classes, average="weighted", zero_division=0))
    present_labels = sorted(set(y_true_mapped), key=lambda x: ordered_classes.index(x))
    mc_macro_f1_present = float(f1_score(y_true_mapped, y_pred_mapped, labels=present_labels, average="macro", zero_division=0))

    cls_report = classification_report(
        y_true_mapped,
        y_pred_mapped,
        labels=ordered_classes,
        output_dict=True,
        zero_division=0,
    )
    per_class = {}
    for cls in ordered_classes:
        entry = cls_report[cls]
        per_class[cls] = {
            "precision": round(float(entry["precision"]), 6),
            "recall": round(float(entry["recall"]), 6),
            "f1_score": round(float(entry["f1-score"]), 6),
            "support": int(entry["support"]),
        }

    mc_cm = confusion_matrix(y_true_mapped, y_pred_mapped, labels=ordered_classes)

    # Stage 2 diagnostic on true attacks
    true_attack_mask = bin_true_arr == 1
    true_attack_total = int(true_attack_mask.sum())
    s1_detected_mask = true_attack_mask & (bin_pred_arr == 1)
    s1_detected_attacks = int(s1_detected_mask.sum())
    s1_missed_attacks = true_attack_total - s1_detected_attacks
    if s1_detected_attacks > 0:
        s2_correct = sum(
            1
            for yt, yp, m in zip(y_true_mapped, y_pred_mapped, s1_detected_mask)
            if m and yt == yp
        )
        s2_cond_acc = round(s2_correct / s1_detected_attacks, 6)
    else:
        s2_correct = 0
        s2_cond_acc = None

    total_elapsed = round(time.time() - started, 2)

    metrics = {
        "metadata": {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "data_path": str(args.data_path),
            "models_dir": str(args.models_dir),
            "device": str(device),
            "batch_size": args.batch_size,
            "chunk_size": args.chunk_size,
            "limit_per_file": args.limit_per_file,
            "is_partial_run": args.limit_per_file is not None,
            "confidence_round_decimals": round_decimals,
            "scaler_n_features_in": int(getattr(scaler, "n_features_in_", -1)),
            "scaler_has_feature_names_in": bool(hasattr(scaler, "feature_names_in_")),
            "total_rows": total_rows,
            "mapped_rows": mapped_rows,
            "unmapped_rows": unmapped_rows,
            "unmapped_label_counts": dict(unmapped_counts),
            "label_normalization_applied": dict(normalization_counts),
            "ordered_classes": ordered_classes,
            "files_evaluated": file_summaries,
            "total_elapsed_seconds": total_elapsed,
            "provenance_note": (
                "Pretrained CNN weights, scaler.pkl, label_encoder_attacks.pkl, and ids/app.py "
                "were obtained from an external Hugging Face repository whose original train/test "
                "split indices are unknown. Metrics reflect evaluation over the provided CSVs as-is."
            ),
        },
        "binary_metrics": {
            "labels": ["BENIGN (0)", "ATTACK (1)"],
            "accuracy": round(bin_acc, 6),
            "precision_attack": round(float(bin_p), 6),
            "recall_attack": round(float(bin_r), 6),
            "f1_attack": round(float(bin_f1), 6),
            "macro_f1": round(bin_macro_f1, 6),
            "confusion_matrix": bin_cm.tolist(),
        },
        "multiclass_metrics": {
            "labels": ordered_classes,
            "accuracy": round(mc_acc, 6),
            "macro_f1_all_15_classes": round(mc_macro_f1, 6),
            "macro_f1_present_classes_only": round(mc_macro_f1_present, 6),
            "present_classes": present_labels,
            "weighted_f1": round(mc_weighted_f1, 6),
            "per_class": per_class,
            "confusion_matrix": mc_cm.tolist(),
        },
        "stage2_diagnostic": {
            "true_attack_rows": true_attack_total,
            "stage1_detected_attack_rows": s1_detected_attacks,
            "stage1_missed_attack_rows_fn": s1_missed_attacks,
            "stage2_correct_given_stage1_detected": s2_correct,
            "stage2_accuracy_given_stage1_detected": s2_cond_acc,
        },
    }

    with open(metrics_path, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2, ensure_ascii=False)

    plot_status = "skipped (--no-plot)"
    if matplotlib_ok:
        title = (
            "CICIDS2017 Two-Stage 1D-CNN Confusion Matrix "
            f"(N={mapped_rows:,} mapped rows"
            + (", PARTIAL SMOKE TEST)" if args.limit_per_file is not None else ")")
        )
        save_confusion_matrix_png(mc_cm, ordered_classes, cm_png_path, title)
        plot_status = str(cm_png_path)
    elif not args.no_plot:
        plot_status = (
            "skipped (matplotlib missing — install matplotlib and run "
            f"--plot-from-metrics {metrics_path})"
        )

    print("\n" + "=" * 72)
    print("EVALUATION SUMMARY")
    print("=" * 72)
    print(f"Total rows            : {total_rows:,}")
    print(f"Mapped rows           : {mapped_rows:,}")
    print(f"Unmapped rows         : {unmapped_rows:,}")
    if unmapped_counts:
        print("Unmapped labels       :")
        for lbl, cnt in unmapped_counts.most_common():
            print(f"  - {lbl!r}: {cnt:,}")
    else:
        print("Unmapped labels       : None")
    if normalization_counts:
        print("Label normalizations  :")
        for rule, cnt in normalization_counts.most_common():
            print(f"  - {rule}: {cnt:,}")
    print("-" * 72)
    print(f"Binary Accuracy       : {bin_acc:.6f}")
    print(f"Binary Attack F1      : {float(bin_f1):.6f} (P={float(bin_p):.6f}, R={float(bin_r):.6f})")
    print(f"15-Class Accuracy     : {mc_acc:.6f}")
    print(f"15-Class Macro-F1     : {mc_macro_f1:.6f} (present classes only: {mc_macro_f1_present:.6f})")
    print(f"15-Class Weighted-F1  : {mc_weighted_f1:.6f}")
    print(f"Stage 2 cond. acc.    : {s2_cond_acc} ({s2_correct:,}/{s1_detected_attacks:,}; Stage 1 FN={s1_missed_attacks:,})")
    print("-" * 72)
    print(f"Predictions CSV       : {preds_path}")
    print(f"Metrics JSON          : {metrics_path}")
    print(f"Confusion Matrix PNG  : {plot_status}")
    print(f"Total elapsed         : {total_elapsed:.2f}s")
    print("=" * 72)


if __name__ == "__main__":
    main()
