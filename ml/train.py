"""
Trains a real scikit-learn RandomForestClassifier on the small demonstration
dataset (dataset.py), reports HONEST cross-validated accuracy (not invented),
then exports the trained trees to JSON so js/threat-detector.js can run
inference entirely in the browser (no server call, no plaintext leaves the
device) by walking the exact same tree structure scikit-learn learned.
"""
import json
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import cross_val_score, StratifiedKFold
from sklearn.metrics import classification_report

from dataset import DATA
from features import extract_features, FEATURE_NAMES

X = np.array([extract_features(t) for t, _ in DATA], dtype=float)
y = np.array([label for _, label in DATA])

clf = RandomForestClassifier(n_estimators=15, max_depth=4, random_state=42, class_weight="balanced")

# Honest accuracy: 5-fold stratified cross-validation on this small demo set.
cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
scores = cross_val_score(clf, X, y, cv=cv)
print(f"5-fold cross-validation accuracy: {scores.mean():.3f} (+/- {scores.std():.3f})")
print(f"Per-fold scores: {[round(s, 3) for s in scores]}")

# Fit on all data for the model we actually ship.
clf.fit(X, y)
preds = clf.predict(X)
print("\nTraining-set classification report (not the generalization estimate above):")
print(classification_report(y, preds, target_names=["safe", "suspicious", "malicious"]))


def export_tree(tree):
    t = tree.tree_
    nodes = []
    for i in range(t.node_count):
        if t.children_left[i] == t.children_right[i] == -1:
            # leaf: value per class -> pick argmax
            value = t.value[i][0]
            cls = int(np.argmax(value))
            nodes.append({"leaf": True, "class": cls})
        else:
            nodes.append({
                "leaf": False,
                "feature": int(t.feature[i]),
                "threshold": float(t.threshold[i]),
                "left": int(t.children_left[i]),
                "right": int(t.children_right[i]),
            })
    return nodes


forest_json = {
    "featureNames": FEATURE_NAMES,
    "classes": ["safe", "suspicious", "malicious"],
    "nTrees": len(clf.estimators_),
    "cvAccuracyMean": round(float(scores.mean()), 3),
    "cvAccuracyStd": round(float(scores.std()), 3),
    "trainedOn": len(DATA),
    "trees": [export_tree(e) for e in clf.estimators_],
}

with open("model.json", "w") as f:
    json.dump(forest_json, f)
print(f"\nExported {len(clf.estimators_)} trees to model.json "
      f"({sum(len(t) for t in forest_json['trees'])} total nodes)")
