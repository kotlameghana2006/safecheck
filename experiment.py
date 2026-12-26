"""Tests whether character patterns in the host name raise recall.
Usage: python experiment.py data.csv   (does not change model.pkl)"""
import sys
from urllib.parse import urlparse

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline


def host_of(url):
    # Host only: paths would let the model learn "no path means legitimate".
    try:
        host = urlparse(url if "://" in url else "http://" + url).hostname or url
    except ValueError:
        host = url
    return host.lower().removeprefix("www.")


def domain_of(host):
    parts = host.split(".")
    size = 3 if len(parts) > 2 and parts[-2] in {"co", "ac", "gov", "org", "com", "bank"} else 2
    return ".".join(parts[-size:])


def split(frame):
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    a, b = next(splitter.split(frame, groups=frame["domain"]))
    return frame.iloc[a], frame.iloc[b]


data = pd.read_csv(sys.argv[1], encoding="utf-8-sig", sep="\t",
                   usecols=["URL", "label"]).drop_duplicates("URL")
data["host"] = data["URL"].map(host_of)
data["domain"] = data["host"].map(domain_of)
# Same splits as train_model.py; the final test set stays untouched.
train_full, _ = split(data)
train, valid = split(train_full)

model = make_pipeline(TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=3, max_features=100000),
                      LogisticRegression(max_iter=1000, class_weight="balanced"))
model.fit(train["host"], train["label"])
print(classification_report(valid["label"], model.predict(valid["host"]),
                            target_names=["phishing", "legitimate"], digits=4))