from flask import Flask, request
from waf import init_waf
from dashboard import build_dashboard

app = Flask(__name__)
init_waf(app)

@app.route("/")
def home():
    return "SentinelShield demo app is running"

@app.route("/search")
def search():
    return f"You searched for: {request.args.get('q', '')}"

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if request.form.get("user") == "admin" and request.form.get("pw") == "admin123":
            return "Welcome"
        return "Invalid credentials", 401
    return '<form method="post">user <input name="user"> pw <input name="pw"><button>Login</button></form>'

@app.route("/dashboard")
def dashboard():
    return build_dashboard()

if __name__ == "__main__":
    app.run(debug=True)