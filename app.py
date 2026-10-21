# app.py - The main server file for JobShield AI

from flask import Flask, render_template, request
from detector import analyze_job_text, validate_input

# Initialize the Flask application
# Think of 'app' as the main website engine
app = Flask(__name__)

@app.route("/", methods=["GET"])
def home():
    """
    Renders the initial homepage for JobShield AI.
    """
    return render_template("index.html")

@app.route("/analyze", methods=["POST"])
def analyze():
    """
    Handles form submission for job text analysis.
    Validates the text and returns rule-based scam detection findings.
    """
    # Extract the user submitted text safely from the form
    job_text = request.form.get("job_text", "")

    # Perform validation (checks for empty input or excessively long text)
    is_valid, error_msg = validate_input(job_text)
    if not is_valid:
        return render_template(
            "index.html", 
            error=error_msg, 
            pasted_text=job_text if len(job_text) <= 500 else job_text[:500]
        )

    # Run the scam analysis engine
    analysis_result = analyze_job_text(job_text)

    # Return the results to the page
    return render_template(
        "index.html",
        result=analysis_result,
        pasted_text=job_text
    )

# This line ensures the server starts only if this file is run directly
if __name__ == "__main__":
    # debug=True automatically reloads the server whenever you save changes to this file
    app.run(debug=True)
