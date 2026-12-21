# PhishGuard Lab — Live College Demo Guide

Follow these exact steps to demonstrate phishing detection across PC1, PC2, and PC3.

---

## Step 1: Prepare PC2 (Harmless Training Simulation Web Page)

Copy `demo_site/index.html` onto PC2 and serve it strictly on PC2's lab interface:

```bash
python3 -m http.server 8080 --bind 192.168.50.20 --directory demo_site
```

Verify the page displays the red **TRAINING SIMULATION** banner and blocks form submissions (storing and sending nothing).

---

## Step 2: Prepare PC3 (PhishGuard Lab)

1. Confirm PhishGuard Lab is installed **only on PC3**.
2. Start PhishGuard Lab:
   ```bash
   ./run.sh
   ```
3. Open `http://127.0.0.1:5000` in PC3's browser.
4. Create the app password on the first-run setup screen.
5. Open **Settings**, enter PC1's IMAP details (`192.168.50.10`, port `993`, SSL/TLS, `certs/pc1-lab.crt`, user `victim`), leave **VirusTotal API Key blank** for the first part of the demo, and click **Save Settings**.
6. Click **Test IMAP** to confirm read-only access succeeds.
7. Return to the **Dashboard** — verify Protection starts **OFF**.

---

## Step 3: Send the Three Demo Emails From PC2 (as `attacker@lab.local` to `victim@lab.local`)

You can send these from Roundcube (`http://192.168.50.10/roundcube`), Thunderbird, or Python's `smtplib` from PC2 to `192.168.50.10:25` using the exact sample `.eml` files in `tests/sample_emails/`.

### Demo Email 1 — Phishing Email (MUST score Dangerous with NO VirusTotal)

- **File:** `tests/sample_emails/demo_phishing.eml`
- **Subject:** `URGENT: Verify your password immediately or your account will be suspended`
- **From:** `IT Helpdesk <attacker@lab.local>`
- **Body (HTML):** Contains link text `https://portal.lab.local/account/verify` pointing to `http://192.168.50.20:8080/index.html` on PC2, plus urgent login/password language.
- **Expected local score:** **85 / 100**
  - Link uses an IP address (`192[.]168[.]50[.]20`): **+35**
  - Visible link text shows a different domain (`portal[.]lab[.]local` vs `192[.]168[.]50[.]20`): **+30**
  - Urgent or password-requesting language: **+20**
- **Expected verdict (NO VirusTotal key):** **Dangerous (red)**
- **Expected VirusTotal status:** Private IP `192.168.50.20` is marked **not applicable** and is **never sent** to VirusTotal.

### Demo Email 2 — Normal Email

- **File:** `tests/sample_emails/demo_normal.eml`
- **Subject:** `Thursday lab meeting notes`
- **From:** `Lab Partner <attacker@lab.local>`
- **Body:** Friendly plain-text note with no links, no urgent pressure, and no risky attachments.
- **Expected local score:** **0 / 100**
- **Expected verdict:**
  - **Without VirusTotal API key:** **Not fully checked (grey)** — explains no API key is configured.
  - **With VirusTotal API key configured:** **No threats found (green)** — zero applicable external indicators; never says "guaranteed safe".

### Demo Email 3 — Public-Link Email

- **File:** `tests/sample_emails/demo_public_link.eml`
- **Subject:** `Reference reading for next week`
- **From:** `Lab Partner <attacker@lab.local>`
- **Body:** Normal message containing `https://example.com/cybersecurity-guide`.
- **Expected local score:** **0 / 100**
- **Expected verdict:**
  - **Without VirusTotal API key:** **Not fully checked (grey)** — reputation check could not be completed.
  - **With VirusTotal API key (PC3 internet interface active):** Queued for VirusTotal v3 lookup (`/urls/...` and `/domains/example.com`). After completion with 0 flags, updates automatically to **No threats found (green)** (cached in SQLite so rescanning reuses quota).

---

## Step 4: Walk Through the Live Demo

1. On PC3, click **Start Protection** (notice browser/desktop alert prompt option).
2. Watch the progress bar scan the latest 50 inbox emails newest first (read and unread, using `BODY.PEEK` so nothing is marked read on PC1).
3. Show **Demo Email 1** immediately flagged **Dangerous (red)** with score **85/100** and plain-English reasons — with **zero internet access** and **no VirusTotal key**.
4. Open the detail view for Demo Email 1:
   - Point out **defanged, unclickable links** (`hxxp://192[.]168[.]50[.]20:8080/index[.]html`).
   - Point out SPF/DKIM/DMARC shown as **unverified**.
   - Point out VirusTotal shows **not applicable** for the private IP.
5. Click **Stop** and show queued lookups halt immediately.
6. *(Optional — requires PC3 internet interface)* Open **Settings**, add your free VirusTotal API key (no restart needed!), click **Test VirusTotal**, save, and click **Start Protection**.
7. Watch **Demo Email 3** (`https://example.com/cybersecurity-guide`) resolve via VirusTotal and update the quota meter (`X / 4 last minute`, `Y / 500 today`).
8. Remove the VirusTotal key in **Settings** and confirm the app immediately returns to local-only mode without restarting.
