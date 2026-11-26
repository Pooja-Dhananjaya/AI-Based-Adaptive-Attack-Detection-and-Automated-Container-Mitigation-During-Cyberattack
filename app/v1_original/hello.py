import os
from flask import Flask, request

app = Flask(__name__)
STORAGE_DIR = os.getenv("STORAGE_DIR", "/app-storage")
STORAGE_FILE = os.path.join(STORAGE_DIR, "list.txt")

# Ensure directory exists if possible
os.makedirs(STORAGE_DIR, exist_ok=True)


@app.route("/", methods=["GET", "POST"])
def hello():
    if request.method == "POST":
        return add_dream()
    else:
        return print_dream()


@app.route("/healthz", methods=["GET"])
def health():
    return {"status": "ok", "version": "v1.0-unmitigated"}, 200


def print_dream():
    html = "<html>"
    html += '<head><link rel="stylesheet" type="text/css" href="static/style.css"></head>'
    html += "<body>"
    html += "<h3>The bucket list. Dream Big!</h3>"
    html += """
            <form action="/" method="post">
            <label for="dream">Add item:</label>
            <input type="text" id="dream" name="dream"><br><br>
            <input type="submit" value="Submit">
            </form> <br><br>
            """
    html += "<h4>My bucket list:</h4>"
    try:
        with open(STORAGE_FILE, "r") as f:
            for line in f:
                html += f"{line.strip()} <br />"
    except FileNotFoundError:
        html += "The list is empty. Go ahead - add the first item!"
    html += "</body></html>"
    return html


def add_dream():
    dream = request.form.get("dream")
    if dream:
        with open(STORAGE_FILE, "a") as f:
            f.write(f"{dream}\n")
    return print_dream()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=80)
