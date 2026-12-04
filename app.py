from flask import Flask, jsonify, render_template, request

from email_loader import EmailLoadError, load_email_from_bytes, load_email_from_string
from scoring import MAX_SCORE, analyze_email

app = Flask(__name__)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    try:
        if "file" in request.files and request.files["file"].filename:
            uploaded = request.files["file"]
            email_msg = load_email_from_bytes(uploaded.read(), uploaded.filename)
        else:
            data = request.get_json(silent=True) or {}
            email_text = data.get("email", "")
            email_msg = load_email_from_string(email_text)
    except EmailLoadError as err:
        return jsonify({"error": str(err)}), 400

    analysis = analyze_email(email_msg)
    analysis["max_score"] = MAX_SCORE
    return jsonify(analysis)


if __name__ == "__main__":
    app.run(debug=True)
