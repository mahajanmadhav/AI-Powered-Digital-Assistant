# AI-Powered Digital Security Assistant

**Developed and integrated by:** Madhav Mahajan  
**Project type:** College minor project / final evaluation prototype

## Overview

Digital Security Assistant is a Python web application that helps users perform an initial security screening of suspicious URLs, SMS messages, email text, QR codes, and authorised websites. It presents clear evidence, practical recommendations, and role-scoped scan history.

The application is designed as a preliminary decision-support tool. It does not guarantee that content or a website is safe, malicious, reachable, or exploitable.

## Implemented Features

### URL screening

- Validates URL format.
- Performs eight local structure checks:
  - URL format
  - IP-address host
  - `@` symbol
  - unusual subdomain pattern
  - encoded domain labels
  - URL length
  - lure-related terms
  - HTTP/HTTPS input scheme
- Produces an explainable score from triggered checks.
- Displays findings, evidence, and a recommended action.
- Does not open submitted URLs.

### SMS and email screening

- Uses transparent local rules for urgency, account restrictions, KYC/account-verification requests, credential requests, payment requests, prize bait, and embedded URL indicators.
- Shows every triggered rule, matched evidence, and score contribution.
- Reuses the URL analyser for embedded HTTP(S) links without double-counting generic link indicators.
- Email screening also checks generic greetings.

### QR-code screening

- Decodes PNG, JPG, and JPEG QR images locally using OpenCV.
- Displays the exact decoded content.
- Routes decoded HTTP(S) URLs through the existing URL analyser.
- Treats plain-text QR content as plain text and does not invent a URL score.
- Never opens decoded URLs.

### Authorised Website Security Review

- Performs a passive review of one authorised website page.
- Checks transport scheme, common security headers, cookie attributes, insecure HTTP form actions, and mixed-content references.
- Requires the user to confirm that they own the website or have permission to review it.
- Does not crawl websites, submit forms, test passwords, exploit vulnerabilities, or claim that a website is exploitable.

### Role-based accounts and scan history

- First-run administrator setup.
- Standard user registration and login.
- Passwords stored as salted PBKDF2 hashes.
- Temporary account lockout after five failed sign-in attempts within ten minutes.
- Standard users can view only their own scan history and dashboard figures.
- Administrators can view all account activity, all scan history, overall metrics, and registered accounts.
- Scan history is stored in SQLite with a shortened, redacted preview where possible.

## Result States

The application uses the following screening outcomes:

- **Potential threat detected** — one or more local warning indicators were found.
- **No obvious warning signs found** — no implemented local pattern matched; this is not proof of safety.
- **Unable to complete assessment** — the input was invalid or a review could not be completed.

## Technology Stack

- Python
- Streamlit
- SQLite
- OpenCV (`opencv-python-headless`)
- pandas
- certifi

## Setup and Launch

```bash
cd /Users/madhavmahajan/Documents/Codex/2026-10-24/files-pasted-by-the-user-act
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Open the URL displayed by Streamlit, normally `http://localhost:8501`.

## First Run

1. Open the application.
2. Create the initial administrator account.
3. Create standard user accounts from the registration page when needed.
4. Standard users see only their own records; administrators see all activity.

## Local Website-Review Demo

The repository includes a deliberately weak local website for authorised classroom demonstration.

In a second Terminal window:

```bash
cd /Users/madhavmahajan/Documents/Codex/2026-10-24/files-pasted-by-the-user-act
source .venv/bin/activate
python demo_website.py
```

Then, in the application, open **Scan & Analyse → Website Review**, confirm authorisation, and enter:

```text
http://localhost:8000
```

## Testing

Run the automated test suite with:

```bash
python -m unittest -v
```

The current automated suite covers URL validation and scoring, SMS rule contributions, account authentication and role-scoped scan history, and website-review configuration findings.

## Deployment Note

The project can be deployed through Streamlit Community Cloud using a GitHub repository and `requirements.txt`.

For a cloud deployment, set the first administrator credentials using deployment secrets:

```toml
admin_username = "your_admin_username"
admin_password = "a-long-unique-password"
```

SQLite is suitable for the evaluation prototype. For permanent cloud accounts and durable multi-user scan history, a managed database such as PostgreSQL or Supabase should replace SQLite.

## Security and Privacy Notes

- Do not enter real passwords, OTPs, PINs, CVVs, bank details, or sensitive personal messages.
- Use the website-review feature only for websites you own or have permission to inspect.
- The project uses no external AI APIs, paid threat-intelligence services, or live reputation APIs.
- Current analysis is based on transparent local rules and observable website configuration data.

## Future Scope

- Local machine-learning baseline using a labelled phishing/benign dataset.
- Formal model evaluation using precision, recall, F1-score, and a confusion matrix.
- Robust email-header and attachment analysis.
- Embedded URL analysis for richer email/SMS workflows.
- Managed cloud database for durable accounts and scan history.
- Mobile application integration for link, SMS, and QR screening.
