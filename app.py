from flask import Flask, render_template, request, jsonify
from email import message_from_string

from return_path_det import check_return_path
from urgency_det import check_urgency
from reply_to_det import check_reply_to

app = Flask(__name__)

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():

    data = request.get_json()
    email_text = data.get("email", "")

    # Convert submitted email into email object
    email_msg = message_from_string(email_text)

    # Run detection functions
    return_path = check_return_path(email_msg)
    urgency = check_urgency(email_msg)
    reply_to = check_reply_to(email_msg)

    results = {
        "return_path": return_path,
        "urgency": urgency,
        "reply_to": reply_to
    }

    return jsonify(results)


if __name__ == "__main__":
    app.run(debug=True)