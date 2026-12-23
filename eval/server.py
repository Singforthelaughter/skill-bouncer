import argparse
import csv
import hashlib
import io
import json
import re
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import gitsync  # noqa: E402
import store as store_mod  # noqa: E402

REPO = HERE.parent
INDEX = HERE / "static" / "index.html"
MAX_BODY = 1024 * 1024
DRAIN_CHUNK = 64 * 1024
DRAIN_CAP = 16 * 1024 * 1024
SOCKET_TIMEOUT = 10
LABEL_ROUTE = re.compile(r"^/api/labels/([^/]+)$")
CSV_COLUMNS = ("id", "name", "source_url", "label", "evidence_url", "notes", "labeled_by", "added_at", "labeled_at")
CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


class HttpError(Exception):
    def __init__(self, status, message, field=None):
        super().__init__(message)
        self.status, self.field = status, field


def csv_cell(value):
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def labels_csv(records):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for record in records:
        writer.writerow([csv_cell(record[c]) for c in CSV_COLUMNS])
    return out.getvalue()


def strict_json(raw):
    def refuse(constant):
        raise ValueError("invalid JSON constant " + constant)

    try:
        value = json.loads(raw.decode("utf-8"), parse_constant=refuse)
    except (ValueError, UnicodeError, RecursionError):
        raise HttpError(400, "body is not valid JSON")
    if not isinstance(value, dict):
        raise HttpError(400, "body must be a JSON object")
    return value


class App:
    def __init__(self, data_dir, sync, user="unknown"):
        self.data_dir = Path(data_dir).resolve()
        self.sync = sync
        self.user = user
        self.store = store_mod.Store(self.data_dir, on_write=sync.notify)
        self.data_dir_id = hashlib.sha1(str(self.data_dir).encode("utf-8")).hexdigest()[:12]
        self.cloud_warning = store_mod.cloud_sync_warning(self.data_dir)

    def snapshot(self):
        records, corrupt = self.store.read_all()
        return {
            "labels": records, "deleted": self.store.deleted_ids(), "stats": self.store.stats(records), "corrupt": corrupt,
            "sync": self.sync.status(), "push_enabled": self.sync.enabled, "branch": self.sync.branch,
            "data_dir_id": self.data_dir_id, "cloud_warning": self.cloud_warning, "user": self.user,
        }

    def save_one(self, body):
        edit = body.get("edit", False)
        if not isinstance(edit, bool):
            raise HttpError(400, "edit must be true or false", "edit")
        try:
            record, created = self.store.upsert(
                body.get("name"), body.get("source_url"), body.get("label"),
                body.get("evidence_url", ""), body.get("notes", ""), self.user, edit,
            )
        except store_mod.ValidationError as exc:
            raise HttpError(400, str(exc), exc.field)
        return {
            "label": record, "created": created, "duplicate": (not created) and not edit,
            "saved_at": store_mod.now_iso(), "stats": self.store.stats(),
        }

    def remove(self, label_id):
        if not store_mod.ID_RE.match(label_id):
            raise HttpError(400, "id must be 12 lowercase hex characters", "id")
        removed = self.store.delete(label_id)
        return {"deleted": removed, "id": label_id, "saved_at": store_mod.now_iso(), "stats": self.store.stats()}

    def import_text(self, raw):
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeError:
            raise HttpError(400, "import text must be UTF-8")
        try:
            result = self.store.import_lines(text, self.user)
        except store_mod.ValidationError as exc:
            raise HttpError(400, str(exc))
        result["saved_at"] = store_mod.now_iso()
        result["stats"] = self.store.stats()
        return result


def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        server_version = "EvalLabels"
        protocol_version = "HTTP/1.1"
        timeout = SOCKET_TIMEOUT

        def log_message(self, fmt, *args):
            return

        def allowed_hosts(self):
            port = self.server.server_address[1]
            return ("127.0.0.1:%d" % port, "localhost:%d" % port)

        def guard(self, mutating):
            if self.headers.get("Host", "") not in self.allowed_hosts():
                raise HttpError(403, "Host header not allowed")
            if mutating:
                if self.headers.get("X-Eval-Client") != "1":
                    raise HttpError(403, "missing X-Eval-Client header")
                origin = self.headers.get("Origin")
                if origin is not None and origin not in ["http://" + h for h in self.allowed_hosts()]:
                    raise HttpError(403, "cross-origin request refused")

        def read_body(self):
            if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                raise HttpError(411, "chunked bodies are not supported")
            length = self.headers.get("Content-Length")
            if length is None or not length.isdigit():
                raise HttpError(411, "Content-Length required")
            if int(length) > MAX_BODY:
                raise HttpError(413, "body larger than %d bytes" % MAX_BODY)
            self.body_consumed = True
            return self.rfile.read(int(length))

        def drain_body(self):
            if self.body_consumed:
                return
            self.body_consumed = True
            length = self.headers.get("Content-Length")
            if "chunked" in self.headers.get("Transfer-Encoding", "").lower() or length is None or not length.isdigit():
                self.close_connection = True
                return
            remaining = int(length)
            if remaining > DRAIN_CAP:
                self.close_connection = True
                return
            try:
                while remaining > 0:
                    chunk = self.rfile.read(min(DRAIN_CHUNK, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            except OSError:
                pass
            if remaining > 0:
                self.close_connection = True

        def refuse(self, status, payload):
            self.close_connection = True
            self.drain_body()
            self.send_json(status, payload)

        def send(self, status, body, content_type, extra=None):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", CSP)
            if self.close_connection:
                self.send_header("Connection", "close")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()

        def send_json(self, status, payload):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send(status, body, "application/json; charset=utf-8")

        def dispatch(self, method):
            self.body_consumed = False
            try:
                mutating = method in ("POST", "DELETE")
                self.guard(mutating)
                path = self.path.split("?", 1)[0]
                self.route(method, path)
            except HttpError as exc:
                payload = {"error": str(exc)}
                if exc.field:
                    payload["field"] = exc.field
                self.refuse(exc.status, payload)
            except Exception as exc:
                self.refuse(500, {"error": "internal error: %s" % type(exc).__name__})

        def route(self, method, path):
            if path == "/" and method == "GET":
                self.send(200, INDEX.read_bytes(), "text/html; charset=utf-8")
            elif path == "/api/labels" and method == "GET":
                self.send_json(200, app.snapshot())
            elif path == "/api/labels" and method == "POST":
                self.send_json(200, app.save_one(strict_json(self.read_body())))
            elif LABEL_ROUTE.match(path) and method == "DELETE":
                self.send_json(200, app.remove(LABEL_ROUTE.match(path).group(1)))
            elif path == "/api/import" and method == "POST":
                self.send_json(200, app.import_text(self.read_body()))
            elif path == "/api/export.csv" and method == "GET":
                body = labels_csv(app.store.read_all()[0]).encode("utf-8")
                self.send(200, body, "text/csv; charset=utf-8",
                          {"Content-Disposition": 'attachment; filename="eval-labels.csv"'})
            elif path == "/api/export.json" and method == "GET":
                body = (json.dumps({"labels": app.store.read_all()[0]}, indent=2, sort_keys=True,
                                   ensure_ascii=False) + "\n").encode("utf-8")
                self.send(200, body, "application/json; charset=utf-8",
                          {"Content-Disposition": 'attachment; filename="eval-labels.json"'})
            elif path == "/api/sync" and method == "GET":
                self.send_json(200, app.sync.status())
            elif path == "/api/sync/now" and method == "POST":
                self.read_body()
                self.send_json(200, app.sync.sync_now())
            elif path in ("/", "/api/labels", "/api/import", "/api/sync", "/api/sync/now") or \
                    path.startswith("/api/export") or LABEL_ROUTE.match(path):
                raise HttpError(405, "method not allowed")
            else:
                raise HttpError(404, "not found")

        def do_GET(self):
            self.dispatch("GET")

        def do_POST(self):
            self.dispatch("POST")

        def do_DELETE(self):
            self.dispatch("DELETE")

        def do_PUT(self):
            self.dispatch("PUT")

        def do_PATCH(self):
            self.dispatch("PATCH")

    return Handler


def create_server(app, port=8765):
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(app))
    server.daemon_threads = True
    return server


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Local labeling UI for the skill-bouncer evaluation set.")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--open", action="store_true", help="open the UI in the default browser")
    parser.add_argument("--no-push", action="store_true", help="save labels locally, never touch git")
    parser.add_argument("--push-branch", default="eval-labels")
    parser.add_argument("--data", default=str(REPO / "eval" / "data"), help="data directory")
    args = parser.parse_args(argv)
    if args.push_branch in gitsync.PROTECTED:
        parser.error("--push-branch must not be main or master")
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    return args


def build_sync(args, data_dir):
    labels_dir = (Path(data_dir) / "labels").resolve()
    try:
        relative = labels_dir.relative_to(REPO.resolve()).as_posix()
    except ValueError:
        sync = gitsync.GitSync(REPO, args.push_branch, push=False)
        sync.message = "auto-push off: data directory is outside the repository"
        return sync
    return gitsync.GitSync(REPO, args.push_branch, relative, push=not args.no_push)


def main(argv=None):
    args = parse_args(argv)
    data_dir = Path(args.data).resolve()
    sync = build_sync(args, data_dir)
    sync.prepare()
    app = App(data_dir, sync, gitsync.git_user_name(REPO))
    sync.counts = lambda: tuple(app.store.stats()[k] for k in ("labeled", "total"))
    sync.worktree_lock = app.store.lock
    if app.cloud_warning:
        print("!" * 70 + "\nWARNING: " + app.cloud_warning + "\n" + "!" * 70)
    if not sync.enabled:
        print(sync.message)
    if sync.warning:
        print("WARNING: " + sync.warning)
    try:
        server = create_server(app, args.port)
    except OSError as exc:
        print("Cannot listen on 127.0.0.1:%d (%s). Pick another with --port." % (args.port, exc))
        return 1
    url = "http://127.0.0.1:%d" % server.server_address[1]
    print("Labeling UI: %s  (data: %s, push branch: %s, push %s)" % (
        url, data_dir, sync.branch, "on" if sync.enabled else "off"))
    if sync.enabled:
        sync.start()
        sync.notify()
    if args.open:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        server.server_close()
        sync.stop(flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
