# Compares seven ML models for binary log threat classification (Section 5.2).
# Evaluates Logistic Regression, Naive Bayes, Random Forest, Linear SVM,
# Gradient Boosting, and DistilBERT (zero-shot and fine-tuned) on F1, AUC, and inference time.

import json
import time
import warnings
import os
warnings.filterwarnings("ignore")
os.environ["TOKENIZERS_PARALLELISM"] = "false"

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, confusion_matrix, roc_curve,
)

# Config
TRAIN_PATH = Path("data/request_logs_dataset.jsonl")
TEST_PATH  = Path("data/request_logs_test.jsonl")
OUT_DIR    = Path("model_comparison_results")
OUT_DIR.mkdir(exist_ok=True)

SELECTED_THRESHOLD = 0.55


# Data loading
def load_jsonl(path: Path) -> pd.DataFrame:
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return pd.DataFrame(rows)


def to_binary_label(df: pd.DataFrame) -> pd.Series:
    it = df.get("incident_type", pd.Series([""] * len(df))).fillna("").str.lower().str.strip()
    rl = df.get("risk_level",    pd.Series([""] * len(df))).fillna("").str.lower().str.strip()
    labels = []
    for inc, risk in zip(it, rl):
        if inc:
            labels.append(0 if inc in {"normal", "normal_404"} else 1)
        else:
            if risk == "low":
                labels.append(0)
            elif risk in {"medium", "high"}:
                labels.append(1)
            else:
                labels.append(None)
    return pd.Series(labels, index=df.index)


print("=" * 65)
print("  MODEL COMPARISON — Web Log Threat Detection")
print("=" * 65)

print("\n[1/7] Loading datasets...")
train_df = load_jsonl(TRAIN_PATH)
test_df  = load_jsonl(TEST_PATH)

train_df["label"] = to_binary_label(train_df)
test_df["label"]  = to_binary_label(test_df)

train_df = train_df[train_df["log"].notnull() & train_df["label"].notnull()].copy()
test_df  = test_df[test_df["log"].notnull()   & test_df["label"].notnull()].copy()

X_train = train_df["log"].astype(str)
y_train = train_df["label"].astype(int)
X_test  = test_df["log"].astype(str)
y_test  = test_df["label"].astype(int)

print(f"     Train : {len(X_train)} samples  |  safe={sum(y_train==0)}, danger={sum(y_train==1)}")
print(f"     Test  : {len(X_test)}  samples  |  safe={sum(y_test==0)},  danger={sum(y_test==1)}")


# Shared TF-IDF vectoriser
print("\n[2/7] Fitting TF-IDF vectoriser (shared across classical models)...")
VEC = TfidfVectorizer(
    lowercase=True,
    stop_words="english",
    ngram_range=(1, 2),
    max_features=5000,
)
X_train_vec = VEC.fit_transform(X_train)
X_test_vec  = VEC.transform(X_test)
print(f"     Vocabulary size: {len(VEC.vocabulary_)}")


# Helper: evaluate a model
def evaluate(name: str, model_type: str, y_true, y_prob,
             train_time: float, inf_time_ms: float) -> dict:
    y_pred = (y_prob >= 0.5).astype(int)
    acc  = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec  = recall_score(y_true, y_pred, zero_division=0)
    f1   = f1_score(y_true, y_pred, zero_division=0)
    try:
        auc = roc_auc_score(y_true, y_prob)
    except Exception:
        auc = float("nan")
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])

    print(
        f"     {name:<28}  Acc={acc:.3f}  Prec={prec:.3f}  "
        f"Rec={rec:.3f}  F1={f1:.3f}  AUC={auc:.3f}  "
        f"Train={train_time:.3f}s  Inf={inf_time_ms:.4f}ms"
    )
    return {
        "Model":                   name,
        "Type":                    model_type,
        "Accuracy":                round(acc,  4),
        "Precision":               round(prec, 4),
        "Recall (Danger)":         round(rec,  4),
        "F1-Score":                round(f1,   4),
        "ROC-AUC":                 round(auc,  4),
        "Train Time (s)":          round(train_time, 4),
        "Inference (ms/sample)":   round(inf_time_ms, 4),
        "_prob": y_prob,
        "_pred": y_pred,
        "_cm":   cm,
    }


# Classical models
print("\n[3/7] Training classical ML models...")

CLASSICAL_MODELS = [
    ("Logistic Regression",
     LogisticRegression(max_iter=4000, class_weight="balanced", solver="liblinear")),

    ("Naive Bayes",
     MultinomialNB()),

    ("Random Forest",
     RandomForestClassifier(n_estimators=100, class_weight="balanced", random_state=42, n_jobs=-1)),

    ("Linear SVM",
     CalibratedClassifierCV(LinearSVC(class_weight="balanced", max_iter=4000))),

    ("Gradient Boosting",
     GradientBoostingClassifier(n_estimators=100, random_state=42)),
]

results = []

for name, clf in CLASSICAL_MODELS:
    t0 = time.perf_counter()
    clf.fit(X_train_vec, y_train)
    train_time = time.perf_counter() - t0

    t0 = time.perf_counter()
    y_prob = clf.predict_proba(X_test_vec)[:, 1]
    inf_time_ms = (time.perf_counter() - t0) / len(X_test) * 1000

    r = evaluate(name, "Classical ML (TF-IDF)", y_test, y_prob, train_time, inf_time_ms)
    r["_clf"] = clf
    results.append(r)


# Zero-Shot HuggingFace model
print("\n[4/7] Zero-Shot HuggingFace model (DistilBERT)...")
try:
    from transformers import pipeline as hf_pipeline

    print("     Downloading/loading zero-shot model (first run may take a minute)...")
    zs = hf_pipeline(
        "zero-shot-classification",
        model="typeform/distilbert-base-uncased-mnli",
        device=-1,
    )

    CANDIDATE_LABELS = ["malicious cyber attack or intrusion", "normal safe web traffic"]

    t0 = time.perf_counter()
    probs_zs = []
    for text in X_test:
        out = zs(text[:256], candidate_labels=CANDIDATE_LABELS)
        idx = out["labels"].index("malicious cyber attack or intrusion")
        probs_zs.append(out["scores"][idx])
    inf_time_ms = (time.perf_counter() - t0) / len(X_test) * 1000

    probs_zs = np.array(probs_zs)
    results.append(evaluate(
        "DistilBERT Zero-Shot", "HuggingFace (zero-shot, no fine-tuning)",
        y_test, probs_zs, 0.0, inf_time_ms
    ))

except Exception as exc:
    print(f"     SKIPPED — {exc}")
    print("     (install transformers or check internet connection)")


# Fine-tuned DistilBERT
print("\n[5/7] Fine-tuned DistilBERT (3 epochs, ~3-5 min on CPU)...")
try:
    import torch
    from transformers import (
        AutoTokenizer,
        AutoModelForSequenceClassification,
        TrainingArguments,
        Trainer,
    )
    from torch.utils.data import Dataset as TorchDataset

    class LogDataset(TorchDataset):
        def __init__(self, texts, labels, tok, max_len=128):
            enc = tok(
                list(texts),
                truncation=True,
                padding=True,
                max_length=max_len,
                return_tensors="pt",
            )
            self.input_ids      = enc["input_ids"]
            self.attention_mask = enc["attention_mask"]
            self.labels         = torch.tensor(list(labels), dtype=torch.long)

        def __len__(self):
            return len(self.labels)

        def __getitem__(self, idx):
            return {
                "input_ids":      self.input_ids[idx],
                "attention_mask": self.attention_mask[idx],
                "labels":         self.labels[idx],
            }

    BERT_MODEL = "distilbert-base-uncased"
    print(f"     Loading tokeniser: {BERT_MODEL}")
    tok = AutoTokenizer.from_pretrained(BERT_MODEL)

    train_ds = LogDataset(X_train.tolist(), y_train.tolist(), tok)
    test_ds  = LogDataset(X_test.tolist(),  y_test.tolist(),  tok)

    model_bert = AutoModelForSequenceClassification.from_pretrained(BERT_MODEL, num_labels=2)

    args = TrainingArguments(
        output_dir="./distilbert_tmp",
        num_train_epochs=3,
        per_device_train_batch_size=16,
        per_device_eval_batch_size=32,
        save_strategy="no",
        report_to="none",
        logging_steps=999999,   # suppress per-step logs
    )

    t0 = time.perf_counter()
    trainer = Trainer(model=model_bert, args=args, train_dataset=train_ds)
    trainer.train()
    train_time_bert = time.perf_counter() - t0
    print(f"     Fine-tuning done in {train_time_bert:.1f}s")

    t0 = time.perf_counter()
    preds_out = trainer.predict(test_ds)
    inf_ms = (time.perf_counter() - t0) / len(X_test) * 1000

    logits = preds_out.predictions
    probs_bert = torch.softmax(torch.tensor(logits, dtype=torch.float32), dim=1)[:, 1].numpy()

    results.append(evaluate(
        "DistilBERT Fine-tuned", "HuggingFace (fine-tuned, 3 epochs)",
        y_test, probs_bert, train_time_bert, inf_ms
    ))

    # cleanup
    import shutil
    shutil.rmtree("./distilbert_tmp", ignore_errors=True)

except Exception as exc:
    print(f"     SKIPPED — {exc}")
    print("     (install torch + transformers, or run on GPU for speed)")


# Save comparison table
print("\n[6/7] Building results table...")
COLS = ["Model", "Type", "Accuracy", "Precision",
        "Recall (Danger)", "F1-Score", "ROC-AUC",
        "Train Time (s)", "Inference (ms/sample)"]
df_res = pd.DataFrame([{c: r[c] for c in COLS} for r in results])
df_res.to_csv(OUT_DIR / "comparison_table.csv", index=False)

print("\n" + "=" * 65)
print("FINAL RESULTS TABLE")
print("=" * 65)
print(df_res.to_string(index=False))
print("=" * 65)


# Plotting helpers
MODEL_COLORS = {
    "Logistic Regression":    "#1565C0",
    "Naive Bayes":            "#E65100",
    "Random Forest":          "#2E7D32",
    "Linear SVM":             "#6A1B9A",
    "Gradient Boosting":      "#C62828",
    "DistilBERT Zero-Shot":   "#795548",
    "DistilBERT Fine-tuned":  "#37474F",
}

def bar_colors(names):
    return [MODEL_COLORS.get(n, "#999") for n in names]

plt.rcParams.update({
    "figure.facecolor": "white",
    "axes.facecolor":   "white",
    "axes.grid":        True,
    "grid.alpha":       0.4,
    "font.size":        11,
})

names = [r["Model"] for r in results]


print("\n[7/7] Generating plots...")

# Plot 1: F1 bar chart
fig, ax = plt.subplots(figsize=(max(8, len(results)*1.5), 5))
vals = [r["F1-Score"] for r in results]
bars = ax.bar(names, vals, color=bar_colors(names), edgecolor="white", linewidth=1.2, width=0.6)
ax.set_ylim(0, 1.09)
ax.set_ylabel("F1-Score (Danger class)", fontsize=12)
ax.set_title("Model Comparison — F1-Score (Danger class)", fontsize=13, fontweight="bold")
ax.bar_label(bars, fmt="%.3f", padding=4, fontsize=10, fontweight="bold")
ax.axhline(y=max(vals), color="grey", linestyle="--", alpha=0.4)
plt.xticks(rotation=20, ha="right")
plt.tight_layout()
plt.savefig(OUT_DIR / "f1_comparison.png", dpi=150, bbox_inches="tight")
plt.close()
print("     Saved: f1_comparison.png")

# Plot 2: ROC-AUC bar chart
fig, ax = plt.subplots(figsize=(max(8, len(results)*1.5), 5))
vals = [r["ROC-AUC"] for r in results]
bars = ax.bar(names, vals, color=bar_colors(names), edgecolor="white", linewidth=1.2, width=0.6)
ax.set_ylim(0, 1.09)
ax.set_ylabel("ROC-AUC", fontsize=12)
ax.set_title("Model Comparison — ROC-AUC", fontsize=13, fontweight="bold")
ax.bar_label(bars, fmt="%.3f", padding=4, fontsize=10, fontweight="bold")
plt.xticks(rotation=20, ha="right")
plt.tight_layout()
plt.savefig(OUT_DIR / "roc_auc_comparison.png", dpi=150, bbox_inches="tight")
plt.close()
print("     Saved: roc_auc_comparison.png")

# Plot 3: Inference time (log scale)
fig, ax = plt.subplots(figsize=(max(8, len(results)*1.5), 5))
vals_t = [r["Inference (ms/sample)"] for r in results]
bars = ax.bar(names, vals_t, color=bar_colors(names), edgecolor="white", linewidth=1.2, width=0.6)
ax.set_yscale("log")
ax.set_ylabel("Inference time (ms / sample) — log scale", fontsize=12)
ax.set_title("Model Comparison — Inference Speed", fontsize=13, fontweight="bold")
ax.bar_label(bars, fmt="%.4f", padding=4, fontsize=9)
plt.xticks(rotation=20, ha="right")
plt.tight_layout()
plt.savefig(OUT_DIR / "inference_time.png", dpi=150, bbox_inches="tight")
plt.close()
print("     Saved: inference_time.png")

# Plot 4: ROC curves (all models on one plot)
fig, ax = plt.subplots(figsize=(8, 7))
ax.plot([0, 1], [0, 1], "k--", alpha=0.35, lw=1.5, label="Random classifier (AUC = 0.50)")
for r in results:
    try:
        fpr_v, tpr_v, _ = roc_curve(y_test, r["_prob"])
        lw = 2.5 if r["Model"] == "Logistic Regression" else 1.5
        ax.plot(fpr_v, tpr_v,
                color=MODEL_COLORS.get(r["Model"], "#999"),
                lw=lw,
                label=f"{r['Model']}  (AUC = {r['ROC-AUC']:.3f})")
    except Exception:
        pass
ax.set_xlabel("False Positive Rate", fontsize=12)
ax.set_ylabel("True Positive Rate (Danger Recall)", fontsize=12)
ax.set_title("ROC Curves — All Models", fontsize=13, fontweight="bold")
ax.legend(loc="lower right", fontsize=9, framealpha=0.9)
plt.tight_layout()
plt.savefig(OUT_DIR / "roc_curves_all.png", dpi=150, bbox_inches="tight")
plt.close()
print("     Saved: roc_curves_all.png")

# Plot 5: Confusion matrices grid
n = len(results)
ncols = min(3, n)
nrows = (n + ncols - 1) // ncols
fig, axes = plt.subplots(nrows, ncols, figsize=(5 * ncols, 4 * nrows))
axes_flat = np.array(axes).flatten() if n > 1 else [axes]

for i, r in enumerate(results):
    ax = axes_flat[i]
    cm = r["_cm"]
    im = ax.imshow(cm, interpolation="nearest", cmap="Blues", vmin=0)
    ax.set_title(r["Model"], fontsize=11, fontweight="bold", pad=6)
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["safe", "danger"], fontsize=10)
    ax.set_yticklabels(["safe", "danger"], fontsize=10)
    ax.set_xlabel("Predicted", fontsize=9)
    ax.set_ylabel("Actual", fontsize=9)
    thresh = cm.max() / 2.0
    for row in range(2):
        for col in range(2):
            ax.text(col, row, str(cm[row, col]),
                    ha="center", va="center", fontsize=16, fontweight="bold",
                    color="white" if cm[row, col] > thresh else "#333")

for j in range(i + 1, len(axes_flat)):
    axes_flat[j].set_visible(False)

plt.suptitle("Confusion Matrices — All Models (Test Set)", fontsize=13,
             fontweight="bold", y=1.01)
plt.tight_layout()
plt.savefig(OUT_DIR / "confusion_matrices.png", dpi=150, bbox_inches="tight")
plt.close()
print("     Saved: confusion_matrices.png")

# Plot 6: Threshold optimisation for Logistic Regression
lr_res = next((r for r in results if r["Model"] == "Logistic Regression"), None)
if lr_res is not None:
    prob_lr = lr_res["_prob"]
    thresholds = np.linspace(0.05, 0.95, 37)
    recalls_t, fprs_t, f1s_t, precs_t = [], [], [], []

    for t in thresholds:
        yp = (prob_lr >= t).astype(int)
        cm_t = confusion_matrix(y_test, yp, labels=[0, 1])
        tn, fp, fn, tp = cm_t.ravel()
        rec_t  = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        fpr_t  = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        f1_t   = f1_score(y_test, yp, zero_division=0)
        prec_t = precision_score(y_test, yp, zero_division=0)
        recalls_t.append(rec_t)
        fprs_t.append(fpr_t)
        f1s_t.append(f1_t)
        precs_t.append(prec_t)

    fig, ax = plt.subplots(figsize=(9, 5))
    ax.plot(thresholds, recalls_t, "b-o",  ms=4, lw=2,   label="Danger Recall")
    ax.plot(thresholds, fprs_t,    "r-s",  ms=4, lw=2,   label="False Positive Rate")
    ax.plot(thresholds, f1s_t,     "g-^",  ms=4, lw=2,   label="F1-Score")
    ax.plot(thresholds, precs_t,   "m-D",  ms=4, lw=1.5, label="Precision")
    ax.axhline(y=0.90, color="blue",    linestyle="--", alpha=0.55,
               label="Recall constraint ≥ 90%")
    ax.axvline(x=SELECTED_THRESHOLD, color="darkred", linestyle="--", alpha=0.75,
               label=f"Selected threshold θ = {SELECTED_THRESHOLD}")

    # shade valid region
    valid_thresholds = [t for t, r in zip(thresholds, recalls_t) if r >= 0.90]
    if valid_thresholds:
        ax.axvspan(min(valid_thresholds), max(valid_thresholds),
                   alpha=0.06, color="blue", label="Valid threshold region")

    ax.set_xlabel("Classification Threshold", fontsize=12)
    ax.set_ylabel("Score", fontsize=12)
    ax.set_title(
        "Threshold Optimisation — Logistic Regression\n"
        "Goal: minimise False Positive Rate while Danger Recall ≥ 90%",
        fontsize=12, fontweight="bold"
    )
    ax.legend(fontsize=9, loc="center right")
    ax.set_xlim(0.04, 0.96)
    ax.set_ylim(-0.02, 1.08)
    plt.tight_layout()
    plt.savefig(OUT_DIR / "threshold_optimisation.png", dpi=150, bbox_inches="tight")
    plt.close()
    print("     Saved: threshold_optimisation.png")

# Print dissertation-ready summary
print("\n" + "=" * 65)
print("  DISSERTATION-READY NUMBERS")
print("=" * 65)
print(f"\n  Dataset: {len(X_train)} train / {len(X_test)} test samples")
print(f"  Class balance (train): {sum(y_train==0)} safe / {sum(y_train==1)} danger "
      f"({100*sum(y_train==1)/len(y_train):.1f}% danger)")
print(f"  Class balance (test):  {sum(y_test==0)} safe / {sum(y_test==1)} danger "
      f"({100*sum(y_test==1)/len(y_test):.1f}% danger)\n")

for r in results:
    print(f"  {r['Model']:<30}  "
          f"Acc={r['Accuracy']:.4f}  "
          f"Prec={r['Precision']:.4f}  "
          f"Rec={r['Recall (Danger)']:.4f}  "
          f"F1={r['F1-Score']:.4f}  "
          f"AUC={r['ROC-AUC']:.4f}  "
          f"Inf={r['Inference (ms/sample)']:.4f}ms")

print("\n  Best model by F1:   ", max(results, key=lambda x: x["F1-Score"])["Model"])
print("  Best model by AUC:  ", max(results, key=lambda x: x["ROC-AUC"])["Model"])
print("  Fastest model:      ",
      min(results, key=lambda x: x["Inference (ms/sample)"] if x["Inference (ms/sample)"] > 0 else 999)["Model"])

print("\n" + "=" * 65)
print("  ALL FILES SAVED TO:", OUT_DIR.resolve())
print("=" * 65)
for f in sorted(OUT_DIR.iterdir()):
    print(f"    {f.name}")
print()
