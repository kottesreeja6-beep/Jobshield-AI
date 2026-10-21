# detector.py - Rule-based scam detection engine for JobShield AI
# This module inspects job offers, emails, and messages for known red flags.
# No paid APIs or external services are needed.

import re

# Maximum allowed input length (characters)
MAX_INPUT_LENGTH = 10000

# Rule Definitions with Tiered Severity
# - tier: "critical" (immediate severe threat like upfront payment or credential theft)
#         or "supporting" (context-dependent warning sign like unusual salary or urgency)
# - explanation: Plain-English reason why this pattern matters
# - verification_tip: Actionable steps for the student
DETECTION_RULES = [
    {
        "id": "sensitive_info",
        "tier": "critical",
        "title": "Requesting Sensitive Passwords, OTPs, or Banking Credentials",
        "explanation": "Legitimate recruiters and employers NEVER ask candidates to share account passwords, one-time passwords (OTPs), PINs, or banking login credentials. These are strictly private secrets.",
        "verification_tip": "Never disclose OTP codes, passwords, or banking credentials to anyone claiming to be a recruiter. Official onboarding and direct-deposit setup only occur through verified corporate portals after signing a contract.",
        "patterns": [
            # Requests to send, share, or need OTPs, passwords, PINs, or verification codes
            r"\b(share|send|provide|enter|submit|give|forward|reply\s+with|type\s+in|need|needs|require|requires|ask\s+for|asks\s+for|verify\s+with|confirm\s+with)\b.{0,40}\b(your\s+|the\s+|this\s+)?((?:\d+[-\s]digit\s+)?(?:verification|security)\s+codes?|otp|one[-\s]time\s+password|passwords?|passcodes?|pins?|cvvs?|login\s+credentials?|banking\s+credentials?)\b",
            # OTP / verification code mentioned as required, needed, or sent
            r"\b((?:\d+[-\s]digit\s+)?(?:verification|security)\s+codes?|otp|one[-\s]time\s+password)\b.{0,50}\b(sent\s+to\s+your|to\s+verify|for\s+verification|to\s+confirm|required|needed|to\s+proceed|to\s+onboard|for\s+onboarding)\b",
            # Banking login or account password requests
            r"\b(bank\s+account\s+(credentials|password|login)|online\s+banking\s+(password|credentials|login)|routing\s+and\s+account\s+number)\b",
            # Credit/debit card photo or details
            r"\b(send|provide|share)\s+(your\s+|the\s+)?(credit\s+card|debit\s+card)\s+(details|number|cvv|photo|information)\b",
            # Fake check cashing
            r"\b(deposit|cash)\s+(a\s+|the\s+|this\s+)?(fake\s+)?(check|cheque)\b.{0,100}\b(wire|send|transfer|refund|vendor|agent)\b",
            r"\b(fake\s+)?(check|cheque)\b.{0,100}\b(deposit|cash)\b.{0,100}\b(wire|send|transfer)\b",
            r"\bmoney\s+(transfer|wire)\s+(agent|representative)\b"
        ]
    },
    {
        "id": "upfront_fee",
        "tier": "critical",
        "title": "Demanding Upfront Fees or Payment Requests",
        "explanation": "Legitimate employers NEVER ask candidates or interns to pay registration fees, interview fees, equipment deposits, or courier charges to get a job. Real employers provide work tools and training at zero cost to the employee.",
        "verification_tip": "Refuse any request to transfer money, wire funds, or pay upfront fees. Genuine companies absorb recruitment and onboarding expenses entirely.",
        "patterns": [
            # Registration, interview, equipment, training, or courier fee combinations
            r"\b(registration|interview|training|application|processing|onboarding|verification|courier|equipment|laptop|shipping|insurance|joining)\s+(courier\s+)?(insurance\s+)?(fee|charges?|deposit|payment|cost|money)\b",
            # Security deposit or refundable fee
            r"\b(security\s+deposit|refundable\s+(deposit|fee|payment|charge|amount|cost)|refundable\s+advance)\b",
            # Action verbs demanding payment before joining or immediately
            r"\b(pay\s+now|pay\s+immediately|transfer\s+the\s+amount|send\s+the\s+fee|payment\s+required\s+before\s+joining)\b",
            # Pay/send/transfer fee to join or start
            r"\b(pay|send|wire|transfer|deposit)\b.{0,30}\b(fee|deposit|charges?|amount|money|\$\d+)\b.{0,40}\b(before\s+joining|to\s+join|to\s+start|for\s+job|for\s+internship|to\s+receive|to\s+claim)\b",
            # Covering equipment/laptop costs
            r"\bcover\s+(your\s+|the\s+)?(equipment|courier|shipping|insurance|laptop|training|delivery)\s+(fee|cost|charge|deposit)\b",
            r"\b(pay|purchase|send\s+money)\s+(before|prior\s+to|to\s+start|to\s+claim|to\s+receive|for\s+your\s+training|for\s+software|for\s+(a\s+)?laptop)\b",
            # Buying gift cards, crypto, or software
            r"\b(buy|purchase)\s+(your\s+own\s+equipment|software\s+license|gift\s+cards?|crypto|bitcoins?)\b",
            # Paying specific currency amounts as fees/deposits
            r"\b(pay|send|wire|transfer|deposit)\s+(\$?\d+(\.\d{2})?|\$\s*\d+(\.\d{2})?)\s*(dollars|usd|inr|rs\.?|eur|gbp)?\s*(refundable|deposit|fee|advance|to\s+receive|to\s+cover)\b",
            r"\bpay\s+a\s+(\$?\d+(\.\d{2})?|\w+)\s+(refundable|advance|security)\b"
        ]
    },
    {
        "id": "guaranteed_placement",
        "tier": "critical",
        "title": "Guaranteed Job or Internship in Exchange for Payment",
        "explanation": "Guaranteed job placement in exchange for registration or course fees is a widespread scam. Genuine positions are earned through fair evaluation, not purchased.",
        "verification_tip": "Verify whether the company exists on legitimate professional networks. Real employers evaluate candidates and never sell offers.",
        "patterns": [
            r"\b(guaranteed|100%|assured)\s+(job|placement|selection|internship|offer\s+letter)\b.{0,100}\b(payment|fee|registration|package|deposit|price|paying)\b",
            r"\b(pay|fee|registration|package|deposit|price|paying)\b.{0,100}\b(guaranteed|100%|assured)\s+(job|placement|selection|internship|offer\s+letter)\b",
            r"\b(pay|fee|charges?|price)\s+(for|to\s+get|to\s+secure)\s+(a\s+|your\s+)?(guaranteed\s+)?(job|placement|internship|offer\s+letter)\b",
            r"\bsecure\s+(a\s+|your\s+)?(guaranteed\s+)?(seat|internship|job|placement|offer)\s+(by|with|upon)\s+(paying|payment|fee)\b",
            r"\bdirect\s+selection\s+(upon|after|with)\s+(payment|fee|registration)\b",
            r"\b100%\s+placement\s+assistance\s+guaranteed\s+(after|upon)\s+(payment|fee)\b"
        ]
    },
    {
        "id": "urgency_pressure",
        "tier": "supporting",
        "title": "Artificial Urgency & High-Pressure Deadlines",
        "explanation": "Scammers frequently use extreme deadlines (such as 10-minute expirations or threats of application cancellation) to pressure victims into paying or disclosing info before researching the employer.",
        "verification_tip": "Legitimate employers give candidates several days to consider an offer and never threaten to cancel an application within minutes. Urgency is a strong signal to slow down and verify.",
        "patterns": [
            # Short deadlines (minutes or hours)
            r"\b(offer\s+expires|valid\s+for|deadline)\b.{0,30}\b(in\s+\d+\s*(minutes?|mins?|hours?|hrs?)|today|tonight|immediately|within\s+\d+\s*(minutes?|mins?|hours?|hrs?))\b",
            # Urgent payment commands
            r"\b(pay|transfer|send\s+money|send\s+the\s+fee)\s+(immediately|now|urgently|within\s+\d+\s*(minutes?|mins?|hours?|hrs?))\b",
            # Threats of cancellation
            r"\b(application|offer|selection|spot)\s+will\s+be\s+(cancelled|revoked|withdrawn|terminated|rejected|lost|given\s+away)\b",
            # Strict immediate action commands
            r"\b(strictly\s+within\s+\d+\s*(minutes?|mins?|hours?|hrs?|days?)|act\s+immediately|respond\s+immediately)\b",
            r"\brespond\s+(immediately|asap|within\s+\d+\s*(minutes?|mins?|hours?|hrs?))\s+(to\s+claim|to\s+secure|or\s+lose|or\s+your\s+offer)\b",
            r"\bfirst\s+\d+\s+(candidates?|applicants?|people)\s+(only|to\s+respond)\b",
            r"\blimited\s+(spots?|vacancies|seats)\s+(available|remaining|left)\s*,\s*(apply|act|message|pay)\s+(now|fast|immediately)\b",
            r"\burgent\s+offer\b"
        ]
    },
    {
        "id": "unrealistic_pay",
        "tier": "supporting",
        "title": "Unusual Compensation or Unrealistic Promises",
        "explanation": "Unusually high compensation (such as $70+/hr or $5,000/week for an entry role or internship) or guaranteed selection without an interview is a contextual warning sign. While high pay by itself is not proof of fraud, it is frequently used as a lure to bypass skepticism.",
        "verification_tip": "Compare the proposed compensation against industry benchmarks on Glassdoor, Levels.fyi, or Indeed for this role. Verify whether the company has an authentic corporate domain and realistic hiring criteria.",
        "patterns": [
            # High salary specifically for interns, students, entry-level, or assistants
            r"\b(intern|internship|entry[-\s]level|student|assistant|trainee|fresher)\b.{0,100}(\$\s*(?:[6-9]\d|\d{3,})(\.\d{2})?\s*(?:per|\/)\s*(?:h(?:ou)?r|day|week)|\$\s*[3-9]\d{3,}(\.\d{2})?\s*(?:per|\/)\s*month)\b",
            r"(\$\s*(?:[6-9]\d|\d{3,})(\.\d{2})?\s*(?:per|\/)\s*(?:h(?:ou)?r|day|week)|\$\s*[3-9]\d{3,}(\.\d{2})?\s*(?:per|\/)\s*month)\b.{0,100}\b(intern|internship|entry[-\s]level|student|assistant|trainee|fresher)\b",
            # High hourly rate for simple tasks (data entry, typing, copy-paste)
            r"\b(data\s+entry|typing|copy\s+paste|simple\s+tasks)\b.{0,150}(\$\s*[3-9]\d(\.\d{2})?|\$\s*\d{3,}(\.\d{2})?)\s*(per|\/)\s*(h(ou)?r|day|week)\b",
            r"(\$\s*[3-9]\d(\.\d{2})?|\$\s*\d{3,}(\.\d{2})?)\s*(per|\/)\s*(h(ou)?r|day|week)\b.{0,150}(data\s+entry|typing|copy\s+paste|simple\s+tasks)\b",
            # High pay with no experience required
            r"\bno\s+(prior\s+)?experience\s+(needed|required|necessary)\b.{0,200}(\$\s*[5-9]\d(\.\d{2})?|\$\s*\d{3,}(\.\d{2})?)\s*(per|\/)\s*(h(ou)?r|day|week)\b",
            r"(\$\s*[5-9]\d(\.\d{2})?|\$\s*\d{3,}(\.\d{2})?)\s*(per|\/)\s*(h(ou)?r|day|week)\b.{0,200}no\s+(prior\s+)?experience\s+(needed|required|necessary)\b",
            # Earning claims
            r"\bearn\s+(\$\s*\d{3,}|\d{4,}\s*(dollars|daily|weekly))\s+(from\s+home|for\s+\d+\s+hours|doing\s+simple|daily|weekly)\b",
            # Hired/selected with no interview
            r"\b(shortlisted|selected|hired|congratulations)\s+(without|with\s+no|no\s+need\s+for)\s+(an?\s+)?(interview|screening|test|resume|evaluation)\b",
            r"\b(selected|hired)\s+immediately\s+without\s+(an?\s+)?(interview|test|call)\b",
            r"\bguaranteed\s+(selection|hiring|appointment)\b"
        ]
    },
    {
        "id": "unofficial_channels",
        "tier": "supporting",
        "title": "Unofficial Communication Channels & Anonymous Messaging",
        "explanation": "Scammers avoid corporate audit trails by directing applicants to anonymous chat apps like Telegram or WhatsApp, or unmonitored mailboxes.",
        "verification_tip": "Verify that recruitment correspondence originates from a verified corporate domain (e.g. name@company.com), not Telegram or free personal mailboxes.",
        "patterns": [
            r"\b(contact|message|chat\s+with|reach\s+out\s+to|connect\s+with)\s+(our\s+)?(hiring\s+manager|hr|recruiter|supervisor|director|team)?\s*(on|via|through)?\s*(telegram|whatsapp|signal)\b",
            r"\btelegram\s*:\s*@\w+\b",
            r"\b(message|contact)\s+(our\s+)?(hiring\s+manager|hr|recruiter|supervisor)?\s*(on\s+telegram\s+at\s+@\w+|on\s+whatsapp)\b",
            r"@\w+(_hr|_recruiter|_team|_jobs|hr)\b",
            r"\bwhatsapp\s*(number|message|chat)?\s*:\s*(\+?\d[\d\s-]{8,}\d)\b",
            r"\b(t\.me\/[a-zA-Z0-9_]+|wa\.me\/[0-9]+)\b",
            r"\bunmonitored\s+(inbox|email|mailbox)\b",
            r"\bdo\s+not\s+reply\s+to\s+this\s+(email|message)\s+as\s+it\s+is\s+unmonitored\b"
        ]
    }
]


def extract_context_sentence(text, match_start, match_end, max_len=140):
    """
    Extracts the sentence or context surrounding a match to show explainable evidence.
    """
    start = max(0, match_start - 40)
    end = min(len(text), match_end + 50)

    snippet = text[start:end].strip()
    snippet = re.sub(r"\s+", " ", snippet)

    if start > 0:
        snippet = "..." + snippet
    if end < len(text):
        snippet = snippet + "..."

    if len(snippet) > max_len:
        snippet = snippet[:max_len] + "..."

    return snippet


def validate_input(text):
    """
    Validates user input text.
    Returns (is_valid, error_message).
    """
    if text is None:
        return False, "Please provide a job offer or recruiter message to analyze."

    cleaned = text.strip()
    if not cleaned:
        return False, "The submitted text is empty. Please paste a job offer, email, or message."

    if len(text) > MAX_INPUT_LENGTH:
        return False, f"The submitted text is too long ({len(text):,} characters). Please limit your input to {MAX_INPUT_LENGTH:,} characters."

    return True, ""


def calculate_risk_score(triggered_rules):
    """
    Calculates an explainable heuristic risk score (0-100) without double-counting.
    
    Principles:
    1. Critical red flags (upfront fee demands, OTP/password theft, paid guaranteed placement)
       are severe dealbreakers and place the offer immediately into 'Higher Concern' (base 70).
       Additional critical flags add +10 points. Supporting flags add +8 points.
    2. Supporting red flags alone (unusual salary, high-pressure urgency, unofficial channels)
       represent contextual warning signs that require verification:
       - 1 Supporting rule: 30 points (Moderate Concern, 25-59)
       - 2 Supporting rules: 45 points (Moderate Concern)
       - 3 Supporting rules: 55 points (Moderate Concern)
    3. Rules within the same category are only counted once (no internal double-counting).
    4. An offer with 0 matched rules receives a baseline score of 5 (Lower Concern).
    """
    if not triggered_rules:
        return 5, "Lower Concern"

    critical_count = sum(1 for r in triggered_rules if r["tier"] == "critical")
    supporting_count = sum(1 for r in triggered_rules if r["tier"] == "supporting")

    if critical_count > 0:
        # First critical flag establishes Higher Concern (70)
        # Additional critical flags add +10
        # Supporting flags add +8 each
        score = 70 + ((critical_count - 1) * 10) + (supporting_count * 8)
    else:
        # Only supporting flags present (contextual warning signs)
        # 1 flag -> 30, 2 flags -> 45, 3 flags -> 55 (all within Moderate Concern 25-59)
        score = 30 + ((supporting_count - 1) * 15)

    # Ensure score stays bounded between 5 and 100
    final_score = min(100, max(5, score))

    # Categorize into explainable concern tiers consistent with UI
    if final_score >= 60:
        category = "Higher Concern"
    elif final_score >= 25:
        category = "Moderate Concern"
    else:
        category = "Lower Concern"

    return final_score, category


def analyze_job_text(text):
    """
    Analyzes job description or recruiter message using rule-based heuristics.
    Returns a structured dictionary with:
    - risk_score: integer from 0 to 100 (heuristic estimate, NOT a probability)
    - risk_category: "Lower Concern", "Moderate Concern", or "Higher Concern"
    - warnings: list of unique triggered warning dicts (each with title, explanation, evidence, verification_tip)
    - total_rules_checked: total number of rules
    - disclaimer: required preliminary assessment notice
    """
    is_valid, error = validate_input(text)
    if not is_valid:
        return {"error": error}

    warnings = []

    # Test each rule against the text
    for rule in DETECTION_RULES:
        rule_matched = False
        evidence_snippets = []

        for pattern in rule["patterns"]:
            matches = list(re.finditer(pattern, text, re.IGNORECASE | re.DOTALL))
            if matches:
                rule_matched = True
                for m in matches[:2]:  # Collect up to 2 unique context snippets per rule
                    evidence = extract_context_sentence(text, m.start(), m.end())
                    if evidence not in evidence_snippets:
                        evidence_snippets.append(evidence)

        # If matched, record the rule ONCE (prevents internal double-counting)
        if rule_matched:
            warnings.append({
                "id": rule["id"],
                "tier": rule["tier"],
                "title": rule["title"],
                "explanation": rule["explanation"],
                "verification_tip": rule["verification_tip"],
                "evidence": evidence_snippets
            })

    # Calculate heuristic score and category
    risk_score, risk_category = calculate_risk_score(warnings)

    return {
        "risk_score": risk_score,
        "risk_category": risk_category,
        "warnings": warnings,
        "warning_count": len(warnings),
        "total_rules_checked": len(DETECTION_RULES),
        "disclaimer": "This is an automated preliminary assessment based on heuristic rules, not a statistical probability or proof of fraud.",
        "clean_notice": "No obvious scam warning signs were detected in this text. However, some scams may not contain recognizable warning phrases. Always verify employer credentials independently."
    }
