import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from render import list_fields, render

BUNDLED_TEMPLATES = Path(__file__).resolve().parent / "templates"
TEMPLATES = Path(os.environ.get("TEMPLATES_DIR") or BUNDLED_TEMPLATES)
PAGES = Path(os.environ.get("PAGES_DIR") or Path(__file__).resolve().parent / "pages")
# Render sets RENDER_EXTERNAL_URL to the public https address of the service.
PUBLIC_URL = (os.environ.get("PUBLIC_URL") or os.environ.get("RENDER_EXTERNAL_URL", "")).rstrip("/")
API_KEY = os.environ.get("API_KEY", "")  # needed to create pages; empty means anyone can
ADMIN_PAGE = Path(__file__).resolve().parent / "admin.html"
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(12)
RESERVED = re.compile(r"health|admin|[0-9a-f]{32}", re.I)
MAX_BODY = 64 * 1024
MAX_DRAIN = 1024 * 1024
CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src https: http: 'self'; "
    "base-uri 'none'; form-action 'none'"
)


class HttpError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def reject_constant(name):
    raise ValueError(f"{name} is not valid JSON")


def parse_body(body, content_type):
    if not body:
        return {}
    text = body.decode("utf-8", "replace")
    if "application/x-www-form-urlencoded" in content_type:
        return dict(parse_qsl(text, keep_blank_values=True))
    try:
        data = json.loads(text, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        raise HttpError(400, "Invalid JSON") from None
    if not isinstance(data, dict):
        raise HttpError(400, "Body must be a JSON object")
    return data


def load_template(name):
    # The strict name pattern also prevents path traversal.
    if not re.fullmatch(r"[\w-]+", name, re.ASCII):
        raise HttpError(404, "Template not found")
    try:
        return (TEMPLATES / f"{name}.html").read_text(encoding="utf-8")
    except FileNotFoundError:
        raise HttpError(404, "Template not found") from None


def save_page(template, variables):
    # The template is stored too, so later template edits do not change existing pages.
    token = secrets.token_hex(16)  # 128 random bits: the address cannot be guessed
    PAGES.mkdir(parents=True, exist_ok=True)
    page = json.dumps({"template": template, "variables": variables})
    (PAGES / f"{token}.json").write_text(page, encoding="utf-8")
    return token


def load_page(token):
    # The strict token pattern also prevents path traversal.
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        raise HttpError(404, "Page not found")
    try:
        page = json.loads((PAGES / f"{token}.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise HttpError(404, "Page not found") from None
    return page["template"], page["variables"]


def same_secret(given, expected):
    return secrets.compare_digest(given.encode("utf-8", "replace"), expected.encode())


def prepare_templates():
    """Fill a new TEMPLATES_DIR with the bundled templates. An existing one is left alone."""
    if TEMPLATES.exists():
        return
    TEMPLATES.parent.mkdir(parents=True, exist_ok=True)
    temporary = TEMPLATES.with_name(TEMPLATES.name + ".tmp")
    shutil.rmtree(temporary, ignore_errors=True)
    shutil.copytree(BUNDLED_TEMPLATES, temporary)
    temporary.rename(TEMPLATES)


template_lock = threading.Lock()


def describe_template(name):
    content = load_template(name)
    version = hashlib.sha256(content.encode()).hexdigest()
    return {"name": name, "content": content, "version": version}


def save_template(name, content, base):
    """Write a template. `base` is the version being replaced, or None to create a new one."""
    if not re.fullmatch(r"[\w-]{1,100}", name, re.ASCII):
        raise HttpError(400, "Use only letters without accents, digits, - and _ in the name")
    if RESERVED.fullmatch(name):
        raise HttpError(400, f'"{name}" is reserved, choose another name')
    if not isinstance(content, str):
        raise HttpError(400, "content must be text")
    path = TEMPLATES / f"{name}.html"
    with template_lock:
        if base is None and path.exists():
            raise HttpError(409, f'A template named "{name}" already exists')
        if base is not None and describe_template(name)["version"] != base:
            raise HttpError(409, "This template was changed elsewhere. Copy your edits, then reload the page.")
        # Write aside then swap, so a page is never built from a half-written template.
        temporary = TEMPLATES / f".{name}.tmp"
        temporary.write_bytes(content.encode("utf-8", "replace"))
        temporary.replace(path)
        return describe_template(name)


def delete_template(name):
    with template_lock:
        load_template(name)  # checks the name and that it exists
        (TEMPLATES / f"{name}.html").unlink()


class Handler(BaseHTTPRequestHandler):
    csp = CSP
    timeout = 30  # seconds before an idle client is dropped

    def handle_request(self):
        try:
            # Read the body before replying: closing a socket with unread data can lose the reply.
            body = self.read_body()
            status, content_type, text = self.respond(body)
        except HttpError as err:
            status, content_type, text = err.status, "text/plain", str(err)
        except OSError as err:
            if isinstance(err, (TimeoutError, ConnectionError)):
                self.close_connection = True
                return
            traceback.print_exc()
            status, content_type, text = 500, "text/plain", "Internal error"
        except Exception:
            traceback.print_exc()
            status, content_type, text = 500, "text/plain", "Internal error"
        self.send(status, content_type, text)

    do_GET = do_HEAD = do_POST = handle_request
    do_PUT = do_PATCH = do_DELETE = do_OPTIONS = handle_request

    def read_body(self):
        if "Transfer-Encoding" in self.headers:
            raise HttpError(411, "Content-Length required")
        length = self.headers.get("Content-Length", "0")
        if not re.fullmatch(r"[0-9]{1,18}", length):
            raise HttpError(400, "Invalid Content-Length")
        length = int(length)
        if length > MAX_BODY:
            self.rfile.read(min(length, MAX_DRAIN))
            raise HttpError(413, "Body too large")
        return self.rfile.read(length)

    def respond(self, body):
        path = self.path.partition("?")[0]
        if path == "/admin" or path.startswith("/admin/"):
            return self.respond_admin(path, body)
        if self.command not in ("GET", "HEAD", "POST"):
            raise HttpError(405, "Method not allowed")
        try:
            url = urlsplit(self.path)
        except ValueError:
            raise HttpError(400, "Invalid URL") from None
        query = dict(parse_qsl(url.query, keep_blank_values=True))
        name = url.path[1:]
        if self.command != "POST" and name == "health":
            return 200, "text/plain", "ok"

        # POST creates a page, and so does GET with variables unless the path is a page's own address.
        is_page = re.fullmatch(r"[0-9a-f]{32}", name)
        creates = self.command == "POST" or (self.command == "GET" and query and not is_page)
        if not creates:
            template, variables = load_page(name)
            return 200, "text/html", render(template, {**variables, **query})

        if API_KEY and not same_secret(self.headers.get("X-API-Key", ""), API_KEY):
            raise HttpError(401, "Missing or wrong X-API-Key header")
        variables = {**query, **parse_body(body, self.headers.get("Content-Type", ""))}
        return 201, "application/json", json.dumps(self.create_page(name or "landing", variables))

    def create_page(self, template_name, variables):
        token = save_page(load_template(template_name), variables)
        return {"url": f"{self.base_url()}/{token}"}

    def respond_admin(self, path, body):
        expected = base64.b64encode(f"admin:{ADMIN_PASSWORD}".encode()).decode()
        given = self.headers.get("Authorization", "").removeprefix("Basic ")
        if not same_secret(given, expected):
            raise HttpError(401, "Password required")

        method = "GET" if self.command == "HEAD" else self.command
        if (method, path) == ("GET", "/admin"):
            nonce = secrets.token_urlsafe(16)
            self.csp = (
                f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; connect-src 'self'; "
                "img-src https: http: 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
            )
            html = ADMIN_PAGE.read_text(encoding="utf-8").replace("__NONCE__", nonce)
            return 200, "text/html", html.replace("__NEEDS_KEY__", "true" if API_KEY else "false")

        # Changes use PUT and DELETE only: browsers do not let other sites send those here.
        prefix = "/admin/api/templates/"
        pages = "/admin/api/pages/"
        if (method, path) == ("GET", "/admin/api/templates"):
            result = sorted(p.stem for p in TEMPLATES.glob("*.html") if re.fullmatch(r"[\w-]+", p.stem, re.ASCII))
        elif (method, path) == ("POST", "/admin/api/preview"):
            data = parse_body(body, "")
            content, variables = data.get("content"), data.get("variables")
            if not isinstance(content, str) or not isinstance(variables, dict):
                raise HttpError(400, "content and variables are required")
            result = {"html": render(content, variables), "fields": list_fields(content)}
        elif path.startswith(prefix) and method == "GET":
            result = describe_template(path.removeprefix(prefix))
        elif path.startswith(prefix) and method == "PUT":
            data = parse_body(body, "")
            result = save_template(path.removeprefix(prefix), data.get("content"), data.get("base"))
        elif path.startswith(prefix) and method == "DELETE":
            delete_template(path.removeprefix(prefix))
            result = {}
        elif path.startswith(pages) and method == "PUT":
            result = self.create_page(path.removeprefix(pages), parse_body(body, ""))
        else:
            raise HttpError(404, "Not found")
        return 200, "application/json", json.dumps(result)

    def base_url(self):
        host, port = self.server.server_address[:2]
        return PUBLIC_URL or f"http://{self.headers.get('Host') or f'{host}:{port}'}"

    def send(self, status, content_type, text):
        payload = text.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Content-Security-Policy", self.csp)
        if self.path.startswith("/admin"):
            self.send_header("Cache-Control", "no-store")
        if status == 401 and self.path.startswith("/admin"):
            self.send_header("WWW-Authenticate", 'Basic realm="Templates", charset="UTF-8"')
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def log_request(self, code="-", size="-"):
        pass  # no access log


def main():
    prepare_templates()
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "3000"))
    with ThreadingHTTPServer((host, port), Handler) as server:
        print(f"Listening on http://{host}:{port}", flush=True)
        shown = "ADMIN_PASSWORD" if os.environ.get("ADMIN_PASSWORD") else ADMIN_PASSWORD
        print(f"Templates: http://{host}:{port}/admin (user: admin, password: {shown})", flush=True)
        if not API_KEY and host not in ("127.0.0.1", "localhost"):
            print("Warning: API_KEY is not set, so anyone who can reach this server can create pages", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
