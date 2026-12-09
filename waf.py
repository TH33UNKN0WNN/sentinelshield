from urllib.parse import unquote_plus
from flask import request, abort
from rules import check
from ratelimit import is_abusive
from logger import log_event

def init_waf(app):
    @app.before_request
    def inspect():
        if request.path.startswith("/dashboard"):
            return
        ip = request.remote_addr

        if is_abusive(ip):
            log_event(ip, "RateLimit", "BLOCKED", request.path)
            abort(429)

        parts = [
            request.path,
            request.query_string.decode(errors="ignore"),
            request.get_data(as_text=True),
            request.headers.get("User-Agent", ""),
            request.headers.get("Referer", ""),
            request.headers.get("Cookie", ""),
        ]
        text = " ".join(parts)
        text = unquote_plus(unquote_plus(text))
        # TODO 2: log suspicious-but-allowed requests too (optional)

        category = check(text)
        if category:
            log_event(ip, category, "BLOCKED", text)
            abort(403)