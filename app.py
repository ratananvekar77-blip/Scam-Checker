from flask import Flask, render_template, request, jsonify
from detector import analyze_text
app = Flask(__name__)

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json()
    text = data.get("text", "").strip()

    if not text:
        return jsonify({"error": "Please enter some text"}), 400

    result = analyze_text(text)
    return jsonify(result)

@app.route("/scams") 
def scams():
    return render_template("scams.html")

@app.route("/apps")
def malicious_apps():
    return render_template("apps.html")

@app.route("/quiz")
def quiz():
    return render_template("quiz.html")

if __name__ == "__main__":
    app.run(debug=True)
