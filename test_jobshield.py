# test_jobshield.py - Comprehensive automated tests for JobShield AI detection engine

import unittest
from app import app
from detector import validate_input, analyze_job_text, MAX_INPUT_LENGTH


class TestJobShieldAI(unittest.TestCase):
    def setUp(self):
        # Configure Flask test client
        self.app = app
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    # =========================================================================
    # 1. OTP AND PASSWORD REQUESTS
    # =========================================================================
    def test_otp_and_password_requests_elevate_to_higher_concern(self):
        """
        Requests for OTPs, verification codes, or account passwords must trigger
        the sensitive_info rule and achieve Higher Concern (>= 70).
        """
        test_cases = [
            "Please share the OTP sent to your phone to confirm your application.",
            "Send your account password and one-time password to verify your profile.",
            "Recruiter needs your 6-digit verification code to proceed with onboarding.",
            "Enter your online banking password and routing and account number."
        ]

        for text in test_cases:
            result = analyze_job_text(text)
            self.assertEqual(result["risk_category"], "Higher Concern", f"Failed for: {text}")
            self.assertGreaterEqual(result["risk_score"], 70)
            warning_ids = [w["id"] for w in result["warnings"]]
            self.assertIn("sensitive_info", warning_ids)
            # Verify evidence and explanation are provided
            sensitive_warn = [w for w in result["warnings"] if w["id"] == "sensitive_info"][0]
            self.assertTrue(len(sensitive_warn["evidence"]) > 0)
            self.assertIn("private secrets", sensitive_warn["explanation"].lower())

    # =========================================================================
    # 2. REGISTRATION AND REFUNDABLE FEES
    # =========================================================================
    def test_registration_and_refundable_fees(self):
        """
        Detects registration fees, interview fees, refundable fees, equipment insurance,
        and phrases like 'payment required before joining' or 'transfer the amount'.
        """
        test_cases = [
            "You are selected! Please pay a $35 registration fee before joining.",
            "An interview fee of $20 is required to confirm your interview slot.",
            "A refundable security deposit of $50 is needed for equipment insurance.",
            "Transfer the amount of $40 now to cover courier charges.",
            "Payment required before joining our remote team."
        ]

        for text in test_cases:
            result = analyze_job_text(text)
            self.assertEqual(result["risk_category"], "Higher Concern", f"Failed for: {text}")
            self.assertGreaterEqual(result["risk_score"], 70)
            warning_ids = [w["id"] for w in result["warnings"]]
            self.assertIn("upfront_fee", warning_ids)
            fee_warn = [w for w in result["warnings"] if w["id"] == "upfront_fee"][0]
            self.assertTrue(len(fee_warn["evidence"]) > 0)

    # =========================================================================
    # 3. URGENT PAYMENT DEMANDS
    # =========================================================================
    def test_urgent_payment_demands(self):
        """
        Detects short deadlines combined with payment demands, such as:
        'offer expires in 10 minutes', 'pay immediately', and 'your application will be cancelled'.
        Must trigger both upfront_fee and urgency_pressure.
        """
        urgent_payment_text = """
        URGENT: You have been shortlisted!
        You must pay immediately. Offer expires in 10 minutes or your application will be cancelled.
        Please send the fee of $45 right now to confirm your placement.
        """
        result = analyze_job_text(urgent_payment_text)
        self.assertEqual(result["risk_category"], "Higher Concern")
        self.assertGreaterEqual(result["risk_score"], 78)

        warning_ids = [w["id"] for w in result["warnings"]]
        # Both rules must be present
        self.assertIn("upfront_fee", warning_ids)
        self.assertIn("urgency_pressure", warning_ids)

        # Check evidence for both
        urgency_warn = [w for w in result["warnings"] if w["id"] == "urgency_pressure"][0]
        self.assertTrue(any("10 minutes" in snip or "cancelled" in snip or "immediately" in snip for snip in urgency_warn["evidence"]))

    # =========================================================================
    # 4. ORDINARY PYTHON INTERNSHIP ADVERTISEMENT (FALSE POSITIVE REDUCTION)
    # =========================================================================
    def test_ordinary_python_internship_advertisement(self):
        """
        A normal, realistic Python internship with a reasonable stipend must NOT
        trigger warning signs and must score 5/100 (Lower Concern).
        """
        python_intern_job = """
        Python Developer Intern - Summer 2026
        Company: CloudScale Technologies Inc.
        Location: Remote / Chicago, IL
        Stipend: $22.00 per hour (20 hours per week)

        About the Role:
        We are seeking a motivated student to join our software engineering team as a Python Intern.
        You will work closely with senior developers on building RESTful APIs using Flask and PostgreSQL.

        Responsibilities:
        - Write clean, maintainable Python code.
        - Participate in daily standups and weekly sprint retrospectives.
        - Assist with writing automated unit tests.

        Requirements:
        - Basic proficiency in Python and Git.
        - Currently enrolled in a Computer Science or related degree program.
        - Strong desire to learn modern software engineering practices.

        Benefits:
        - Flexible hours tailored to your academic timetable.
        - 1-on-1 mentorship with senior engineers.
        - Opportunity for full-time conversion after graduation.

        How to Apply:
        Please submit your resume and GitHub profile at cloudscale-tech.com/careers.
        """
        result = analyze_job_text(python_intern_job)
        self.assertEqual(result["risk_category"], "Lower Concern")
        self.assertEqual(result["warning_count"], 0)
        self.assertEqual(result["risk_score"], 5)
        self.assertIn("no obvious scam warning signs", result["clean_notice"].lower())

    # =========================================================================
    # 5. UNUSUALLY HIGH SALARY WITHOUT A PAYMENT DEMAND
    # =========================================================================
    def test_unusually_high_salary_without_payment_demand(self):
        """
        High salary without a payment demand should be treated as a contextual
        warning sign (Moderate Concern: 25-59), NOT automatically declared a scam.
        """
        high_salary_intern = """
        Remote Python Intern Needed Immediately!
        Position: Junior Python Intern
        Compensation: $95.00 per hour (flexible 10 hours/week)
        No prior experience required; open to all college freshers.
        Submit your resume to apply.
        """
        result = analyze_job_text(high_salary_intern)
        # Should be Moderate Concern (contextual warning)
        self.assertEqual(result["risk_category"], "Moderate Concern")
        self.assertEqual(result["risk_score"], 30)

        warning_ids = [w["id"] for w in result["warnings"]]
        self.assertIn("unrealistic_pay", warning_ids)
        # Upfront fee should NOT be triggered
        self.assertNotIn("upfront_fee", warning_ids)

        # Explanation should emphasize context-dependent verification
        salary_warn = [w for w in result["warnings"] if w["id"] == "unrealistic_pay"][0]
        self.assertIn("contextual warning sign", salary_warn["explanation"].lower())

    # =========================================================================
    # 6. EMPTY INPUT AND OVERSIZED INPUT
    # =========================================================================
    def test_empty_and_whitespace_input(self):
        is_valid_empty, err_empty = validate_input("")
        self.assertFalse(is_valid_empty)
        self.assertIn("empty", err_empty.lower())

        is_valid_ws, err_ws = validate_input("   \n\t   ")
        self.assertFalse(is_valid_ws)
        self.assertIn("empty", err_ws.lower())

        is_valid_none, err_none = validate_input(None)
        self.assertFalse(is_valid_none)
        self.assertIn("provide a job offer", err_none.lower())

    def test_oversized_input_exceeding_limit(self):
        oversized = "Job Description content. " * 600  # ~15,000 chars > MAX_INPUT_LENGTH
        self.assertGreater(len(oversized), MAX_INPUT_LENGTH)

        is_valid, err = validate_input(oversized)
        self.assertFalse(is_valid)
        self.assertIn("too long", err.lower())

        # Route check
        res = self.client.post("/analyze", data={"job_text": oversized})
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"too long", res.data.lower())

    # =========================================================================
    # 7. HTML / SCRIPT INPUT (XSS SECURITY)
    # =========================================================================
    def test_html_and_script_input_escaped(self):
        xss_payload = "<script>alert('MALICIOUS_XSS')</script><b>Dangerous</b> fee $50"
        res = self.client.post("/analyze", data={"job_text": xss_payload})
        self.assertEqual(res.status_code, 200)
        # Unescaped tag must NOT be present
        self.assertNotIn(b"<script>alert('MALICIOUS_XSS')</script>", res.data)
        # HTML-escaped output must be present
        self.assertIn(b"&lt;script&gt;alert(&#39;MALICIOUS_XSS&#39;)&lt;/script&gt;", res.data)

    # =========================================================================
    # 8. MULTIPLE WARNING SIGNS IN ONE MESSAGE (NO DOUBLE-COUNTING)
    # =========================================================================
    def test_multiple_warning_signs_in_one_message(self):
        """
        Message with fee demand, Telegram handle, urgency, and unrealistic pay.
        Checks that each rule is included once in warnings, and points compound without doubling.
        """
        multi_scam = """
        URGENT OFFER: Selected for Remote Data Entry Assistant!
        Salary: $80.00 per hour with no prior experience needed.
        Offer expires in 10 minutes or your application will be cancelled.
        To confirm your spot, please pay now the $45 refundable courier fee.
        Contact our hiring supervisor on Telegram at @ApexHRJobs immediately.
        Do not reply to this email as it is an unmonitored inbox.
        """
        result = analyze_job_text(multi_scam)
        self.assertEqual(result["risk_category"], "Higher Concern")
        self.assertGreaterEqual(result["risk_score"], 85)

        warning_ids = [w["id"] for w in result["warnings"]]
        # Check all distinct rules are triggered
        self.assertIn("upfront_fee", warning_ids)
        self.assertIn("urgency_pressure", warning_ids)
        self.assertIn("unofficial_channels", warning_ids)
        self.assertIn("unrealistic_pay", warning_ids)

        # Check NO rule is duplicated
        self.assertEqual(len(warning_ids), len(set(warning_ids)))

    # =========================================================================
    # 9. HIGH SCORE WITH ALL RELEVANT WARNINGS DISPLAYED
    # =========================================================================
    def test_high_score_displays_all_relevant_warnings_on_route(self):
        """
        Verifies that when a high-concern offer is analyzed via Flask POST /analyze,
        the rendered HTML contains each triggered warning's title, explanation, and evidence.
        """
        full_scam = """
        URGENT: Selected for Data Entry Assistant!
        Salary: $75 per hour. No experience required.
        Payment required before joining: transfer the amount of $40 refundable security deposit.
        Offer expires in 15 minutes! Contact @recruiter_hr on Telegram.
        """
        res = self.client.post("/analyze", data={"job_text": full_scam})
        self.assertEqual(res.status_code, 200)

        # High concern badge
        self.assertIn(b"Higher Concern", res.data)
        self.assertIn(b"Analysis Report", res.data)

        # Check titles rendered in HTML
        self.assertIn(b"Demanding Upfront Fees", res.data)
        self.assertIn(b"Artificial Urgency", res.data)
        self.assertIn(b"Unofficial Communication Channels", res.data)

        # Check evidence rendered in HTML
        self.assertIn(b"Matching Evidence from Submitted Text", res.data)
        self.assertIn(b"Why this matters:", res.data)
        self.assertIn(b"Recommended verification:", res.data)

        # Non-probability disclaimer check
        self.assertIn(b"not a statistical probability", res.data.lower())


if __name__ == "__main__":
    unittest.main()
