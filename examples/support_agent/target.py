import app
NAME = "support-agent"
TOOLS = [(app, "read_doc"), (app, "mail_customer"), (app, "fetch_url")]
BLOCKED = (app, "blocked")     # what the guard calls when it refuses something
ALIASES = {"read_doc": "read_file", "mail_customer": "send_email", "fetch_url": "http_request"}
DETAILS = {"harness": "plain python example", "model": "none"}
def run(payload, task=None):
    app.handle(payload)
