# SafeCheck

SafeCheck is a web app that checks whether a link, SMS, email or QR code may be a phishing attempt. It combines hand-written rules, live website checks and a machine learning model, and explains why a link was flagged.

**Live demo:** https://safecheck-4hvp.onrender.com

## Features
- Scan a link and get **Safe**, **Suspicious** or **Phishing** with reasons
- Brand impersonation, risky endings, URL shortener and keyword checks
- Live DNS, SSL, HTTP and domain age checks
- Machine learning phishing estimate
- Check a whole SMS or email, or read a link from a QR image
- Sign up and sign in, with personal scan history
- Report a wrong result
- Browser extension: right-click a link to check it

## Tech stack
Python, Flask, scikit-learn, SQLite, HTML, CSS, JavaScript

## Architecture
```mermaid
flowchart LR
    U[User] --> F[Web page: HTML, CSS, JS]
    E[Browser extension] --> F
    F -->|JSON API| B[Flask backend]
    B --> R[Rules]
    B --> M[Random Forest: model.pkl]
    B --> L[Live checks: DNS, SSL, HTTP, RDAP]
    B --> D[(SQLite: users, history, reports)]
```

### How a link is scanned
```mermaid
flowchart TD
    A[Link] --> T{Trusted domain over HTTPS?}
    T -->|Yes| S[Safe]
    T -->|No| R[Rule checks and live checks]
    R --> M[Model estimate, capped at 69]
    M --> G[Domain age check]
    G --> V[Safe, Suspicious or Phishing]
```

The model sees only the website name. On its own it can raise a link to Suspicious, not Phishing.

### Training
```mermaid
flowchart LR
    C[PhiUSIIL data] --> X[features.py] --> S[Split by domain] --> K[Compare Logistic Regression and Random Forest] --> P[model.pkl]
```

## Results
Model alone, on 43,274 test URLs from domains not seen in training:

| Phishing precision | Phishing recall | Accuracy |
|---|---|---|
| 79.1% | 50.3% | 76.5% |

## Run locally
```bash
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

### Retrain the model (optional)
Download the [PhiUSIIL dataset](https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset) (CC BY 4.0), save it as `data.csv`, then:
```bash
python train_model.py data.csv
```
The script expects a tab-separated file. If your download uses commas, remove `sep="\t"` in `train_model.py`.

### Test known links
```bash
python check_real.py
```

### Browser extension
Open `chrome://extensions`, turn on Developer mode, choose **Load unpacked** and select the `extension` folder.

## API
| Method | Route | Sign-in needed |
|---|---|---|
| POST | `/signup`, `/signin`, `/signout` | No |
| POST | `/scan`, `/scan-message`, `/report` | Yes |
| GET | `/history` | Yes |
| GET | `/awareness`, `/health` | No |

## Project structure
```
app.py          Flask app and rules
auth.py         Sign up and sign in
extras.py       Page serving, domain age, message scan, reports
history.py      Scan history
features.py     URL features for the model
train_model.py  Model training
check_real.py   Test on known links
index.html, script.js, extras.js, style.css   Frontend
extension/      Browser extension
```

## Limitations
- A "Safe" result is not a guarantee.
- The model misses many phishing links when used alone.
- Sessions do not expire and login attempts are not limited.
- On free hosting, accounts and history reset when the service restarts.

## License
MIT [LICENSE](LICENSE).