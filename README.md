# 🛡️ JobShield AI

> **Smart Fake Job & Internship Scam Detector for Students and Early-Career Job Seekers**

JobShield AI is an open-source, privacy-first web application designed to help college students and early-career job seekers detect fraudulent recruitment offers, fake internships, and phishing messages before falling victim to employment scams.

---

## 📌 Problem Statement

College students and new graduates are prime targets for employment fraud:
* Scammers impersonate reputable brands and post fake remote roles on LinkedIn, Telegram, and job boards.
* Students are lured with promises of $50–$100/hr for simple tasks, only to be pressured into paying "courier insurance" or "registration fees" for equipment that never arrives.
* Victims are directed away from official corporate communication channels into anonymous messaging apps (Telegram, WhatsApp) or tricked into disclosing bank login credentials, one-time passwords (OTPs), and credit card details.

**JobShield AI** acts as a first line of defense: paste any suspicious recruiter message, offer letter, or job posting to receive an immediate, explainable heuristic risk assessment with actionable verification guidance.

---

## ✨ Features

* **🛡️ Explainable Heuristic Risk Scoring (0–100):**
  * Categorizes offers into **Lower Concern**, **Moderate Concern**, or **Higher Concern**.
  * Critical red flags (upfront fee demands, OTP/password theft) immediately elevate the offer into the *Higher Concern* tier.
* **🔍 Contextual Pattern Detection:**
  * **Upfront Fees & Deposits:** Detects registration, interview, equipment, training, courier, and processing fee demands.
  * **Sensitive Credential Theft:** Identifies requests for one-time passwords (OTPs), account passwords, PINs, or online banking access.
  * **Paid Guaranteed Placements:** Flags "100% placement" or "guaranteed offer letters" sold for money.
  * **Artificial Urgency:** Detects high-pressure tactics (e.g., "offer expires in 10 minutes", "pay immediately", "application will be cancelled").
  * **Contextual Salary Analysis:** Flags unusually high pay for entry-level/intern roles ($70+/hr) as a contextual sign to investigate, without falsely labeling ordinary high-salary senior jobs.
  * **Unofficial Channels:** Highlights redirection to anonymous handles on Telegram, WhatsApp, or unmonitored inboxes.
* **📑 Highlighted Evidence & Rationale:**
  * Every triggered warning displays the exact matching sentence from the text and explains *why* the pattern is risky.
* **🔒 Privacy-First & Zero Paid APIs:**
  * Runs entirely on local rule-based heuristics in Python.
  * No user data is sent to third-party AI APIs or stored in databases.
* **📱 Responsive & Accessible UI:**
  * Modern cybersecurity aesthetic built with HTML5, Vanilla CSS, and lightweight JavaScript.
  * Includes a built-in "⚡ Load Sample Scam" button for quick demonstrations.

---

## 🛠️ Technologies Used

* **Backend:** Python 3.10+ & [Flask](https://flask.palletsprojects.com/)
* **Detection Engine:** Native Python Regular Expressions (`re`) — zero external API keys or costs required
* **Frontend:** Semantic HTML5, Vanilla CSS (Modern Navy/Teal Cybersecurity Theme), JavaScript (ES6)
* **Testing:** Python `unittest` framework (100% test pass rate across 10 test suites)

---

## 📸 Screenshots

*(Screenshots can be added here after capturing preview images in your browser)*

```text
+-----------------------------------------------------------------------+
| 🛡️ JobShield AI               Home  Analyze  How It Works  Safety Tips |
+-----------------------------------------------------------------------+
|                                                                       |
|   Spot Fake Job Offers & Internship Scams Before You Apply            |
|   [ ⚡ Load Sample Scam ]  [ Clear ]                                  |
|   +---------------------------------------------------------------+   |
|   | Paste the suspicious recruiter message or email here...       |   |
|   +---------------------------------------------------------------+   |
|   [ 🛡️ Analyze Job Offer ]                                         |
|                                                                       |
|   Analysis Report                                [ 🚨 Higher Concern ]|
|   Estimated Risk Score: 86 / 100                                      |
|   ==============================================                      |
|   🚩 Demanding Upfront Fees or Equipment Deposits                     |
|      Evidence: "...cover your equipment courier insurance fee..."      |
|   🚩 Artificial Urgency & High-Pressure Deadlines                     |
|      Evidence: "URGENT OFFER: Dear Candidate..."                      |
|   🚩 Unofficial Communication Channels                                |
|      Evidence: "...message our hiring manager on Telegram..."         |
+-----------------------------------------------------------------------+
```

---

## 🚀 Installation & Local Setup

### Prerequisites
* **Python 3.10** or higher installed on your computer.

### Step 1: Clone or Download the Repository
```bash
git clone https://github.com/YOUR_USERNAME/JobShield-AI.git
cd JobShield-AI
```

### Step 2: (Optional but Recommended) Create a Virtual Environment
* **On Windows (PowerShell):**
  ```powershell
  python -m venv venv
  .\venv\Scripts\Activate.ps1
  ```
* **On macOS / Linux:**
  ```bash
  python3 -m venv venv
  source venv/bin/activate
  ```

### Step 3: Install Dependencies
```bash
pip install -r requirements.txt
```

---

## 💻 How to Run the Application

Start the local Flask development server:
```bash
python app.py
```

Once started, open your web browser and navigate to:
👉 **`http://127.0.0.1:5000`**

To stop the server at any time, press **`Ctrl` + `C`** in your terminal.

---

## 🧪 How to Run Automated Tests

JobShield AI includes a comprehensive automated test suite covering edge cases, legitimate jobs, urgent payment demands, credential theft, and XSS safety.

Run the tests using Python's built-in `unittest` runner:
```bash
python -m unittest test_jobshield.py -v
```

All 10 test suites will run and display detailed pass/fail reports.

---

## ⚖️ Limitations & Privacy Considerations

* **Automated Preliminary Assessment:** JobShield AI provides heuristic risk indicators based on known scam patterns. It is **not** a statistical probability or legal proof of fraud.
* **No Guarantee of Authenticity:** Scammers continuously adapt their language. A lower score (e.g. 5/100) indicates that no obvious keywords were detected, but does **not** guarantee that an offer is genuine. Students must always verify employer credentials independently through official corporate websites.
* **Privacy by Design:** Submitted job text is evaluated in volatile memory during the request and is **never** saved to a database, logged, or shared with third parties.

---

## 📄 License

This project is licensed under the **MIT License** — you are free to use, modify, and distribute it for educational and non-commercial purposes.
