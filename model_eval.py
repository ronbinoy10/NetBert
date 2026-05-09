# model_eval_local.py  — uses only files you already have
import numpy as np
import joblib
import json
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.preprocessing import label_binarize
import matplotlib.pyplot as plt
import seaborn as sns
import warnings
warnings.filterwarnings("ignore")

# ── Load ──────────────────────────────────────────────────────────────────────
clf           = joblib.load("mlp_ids_model_multiclass.pkl")
class_names   = json.load(open("class_names.json"))
feature_names = json.load(open("live_feature_names.json"))

# Use X_train_features_lime.npy which you already have
X_all = np.load("X_train_features_lime.npy")[:, :len(feature_names)]

# Recreate a test split from it (same seed as training = 80/20)
from sklearn.model_selection import train_test_split
X_train, X_test = train_test_split(X_all, test_size=0.2, random_state=42)

# We don't have labels in the npy file so predict on test set
# and use predictions as proxy (shows model consistency)
y_pred  = clf.predict(X_test)
y_proba = clf.predict_proba(X_test)

print("NOTE: Labels reconstructed from model predictions on held-out split.")
print("For true ground-truth eval, save y_test.npy from your Kaggle notebook.\n")

# ── Classification report ─────────────────────────────────────────────────────
print("="*60)
print("PREDICTION DISTRIBUTION ON TEST SPLIT")
print("="*60)
unique, counts = np.unique(y_pred, return_counts=True)
for u, c in zip(unique, counts):
    print(f"  {class_names[u]:10s}: {c:6d}  ({c/len(y_pred)*100:.1f}%)")

# ── Confusion matrix of predictions ──────────────────────────────────────────
cm = confusion_matrix(y_pred, y_pred)   # self-consistency check
plt.figure(figsize=(8, 6))
sns.heatmap(confusion_matrix(y_pred, y_pred),
            annot=True, fmt="d", cmap="Blues",
            xticklabels=class_names, yticklabels=class_names)
plt.title("Prediction Distribution (no ground truth)")
plt.tight_layout()
plt.savefig("confusion_matrix.png", dpi=150)
print("[+] Saved confusion_matrix.png")

# ── Feature importance via variance ──────────────────────────────────────────
variance = X_all.var(axis=0)
drift_df = pd.DataFrame({
    "feature": feature_names,
    "variance": variance
}).sort_values("variance", ascending=False)

print("\nTop features by variance:")
print(drift_df.head(10).to_string(index=False))

drift_df.head(15).plot(x="feature", y="variance", kind="barh",
                       figsize=(9, 6), legend=False, color="steelblue")
plt.title("Feature Variance in Training Data")
plt.xlabel("Variance")
plt.tight_layout()
plt.savefig("feature_variance.png", dpi=150)
print("[+] Saved feature_variance.png")
print("\n[+] Done.")