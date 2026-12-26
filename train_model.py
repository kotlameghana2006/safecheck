"""Train the phishing model. Usage: python train_model.py PhiUSIIL_Phishing_URL_Dataset.csv"""
import sys
from urllib.parse import urlparse

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from features import extract_features


def domain_of(url):
    try:
        host = urlparse(url if "://" in url else f"http://{url}").hostname or url
    except ValueError:
        return url
    parts = host.lower().split(".")
    size = 3 if len(parts) > 2 and parts[-2] in {"co", "ac", "gov", "org", "com", "bank"} else 2
    return ".".join(parts[-size:])


def split(frame):
    # The same domain never lands on both sides.
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    a, b = next(splitter.split(frame, groups=frame["domain"]))
    return frame.iloc[a], frame.iloc[b]


data = pd.read_csv(sys.argv[1], encoding="utf-8-sig", sep="\t", usecols=["URL", "label"]).drop_duplicates("URL")
data["domain"] = data["URL"].map(domain_of)
train_full, test = split(data)
train, valid = split(train_full)

X = lambda frame: [extract_features(u) for u in frame["URL"]]
models = {
    "logistic": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, class_weight="balanced")),
    "forest": RandomForestClassifier(n_estimators=100, max_depth=18, min_samples_leaf=3,
                                     class_weight="balanced", random_state=42, n_jobs=-1),
}

scores = {}
for name, model in models.items():
    model.fit(X(train), train["label"])
    scores[name] = f1_score(valid["label"], model.predict(X(valid)), pos_label=0)  # 0 = phishing
    print(f"{name}: validation phishing F1 = {scores[name]:.4f}")

best = models[max(scores, key=scores.get)]
predicted = best.predict(X(test))
print("\nTest set, best model:")
print(classification_report(test["label"], predicted, target_names=["phishing", "legitimate"], digits=4))
print("Confusion matrix (rows = actual, columns = predicted):")
print(confusion_matrix(test["label"], predicted))
joblib.dump(best, "model.pkl", compress=3)
print("\nSaved model.pkl")