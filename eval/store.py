import datetime
import hashlib
import json
import os
import re
import shutil
import threading
import urllib.parse
from pathlib import Path

LABELS = ("safe", "unsafe")
TARGET = 100
NAME_MAX = 120
NOTES_MAX = 2000
URL_MAX = 2000
IMPORT_MAX_LINES = 5000
ID_RE = re.compile(r"^[0-9a-f]{12}$")
FIELDS = (
    "added_at", "evidence_url", "id", "label", "labeled_at", "labeled_by",
    "name", "notes", "source_url", "updated_at", "version",
)
LEGACY_FIELDS = tuple(f for f in FIELDS if f != "updated_at")
DELETED_FILE = "deleted.json"
CLOUD_MARKERS = ("onedrive", "icloud", "dropbox", "google drive")
TMP_PREFIX = ".tmp-"


class ValidationError(ValueError):
    def __init__(self, message, field=None):
        super().__init__(message)
        self.field = field


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cloud_sync_warning(path):
    low = str(path).lower()
    for marker in CLOUD_MARKERS:
        if marker in low:
            return (
                "Data directory is inside a cloud-synced folder (" + marker + "). "
                "Sync clients can corrupt label files mid-session. Move the clone out of it."
            )
    return None


def normalise_url(raw, field="source_url"):
    if not isinstance(raw, str):
        raise ValidationError("URL must be text", field)
    text = raw.strip()
    if not text or len(text) > URL_MAX:
        raise ValidationError("URL is required and must be at most %d characters" % URL_MAX, field)
    if any(ord(c) < 33 or ord(c) == 127 for c in text):
        raise ValidationError("URL must not contain spaces or control characters", field)
    try:
        parts = urllib.parse.urlsplit(text)
        port = parts.port
    except ValueError:
        raise ValidationError("URL is not valid", field)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValidationError("Only http and https URLs are accepted (got %r)" % (scheme or "none"), field)
    host = (parts.hostname or "").lower()
    if not host:
        raise ValidationError("URL has no host", field)
    if parts.username is not None or parts.password is not None:
        raise ValidationError("URL must not contain credentials", field)
    if host.startswith("www."):
        host = host[4:]
    if ":" in host:
        host = "[" + host + "]"
    netloc = host + (":%d" % port if port else "")
    path = parts.path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4].rstrip("/")
    query = "?" + parts.query if parts.query else ""
    return "%s://%s%s%s" % (scheme, netloc, path, query)


def make_id(source_url):
    return hashlib.sha1(normalise_url(source_url).encode("utf-8")).hexdigest()[:12]


def _text(value, field, maximum, required=False):
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValidationError("%s must be text" % field, field)
    value = value.strip()
    if required and not value:
        raise ValidationError("%s is required" % field, field)
    if len(value) > maximum:
        raise ValidationError("%s must be at most %d characters" % (field, maximum), field)
    if field == "name" and any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValidationError("name must not contain control characters", field)
    return value


def _label(value):
    if value is None or value == "":
        return None
    if value not in LABELS:
        raise ValidationError("label must be safe, unsafe or blank", "label")
    return value


def clean_input(name, source_url, label=None, evidence_url="", notes=""):
    evidence = _text(evidence_url, "evidence_url", URL_MAX)
    if evidence:
        normalise_url(evidence, "evidence_url")
    return {
        "name": _text(name, "name", NAME_MAX, required=True),
        "source_url": _text(source_url, "source_url", URL_MAX, required=True),
        "label": _label(label),
        "evidence_url": evidence,
        "notes": _text(notes, "notes", NOTES_MAX),
    }


def check_record(obj, stem):
    if not isinstance(obj, dict) or set(obj) not in (set(FIELDS), set(LEGACY_FIELDS)):
        raise ValidationError("record fields do not match the schema")
    if "updated_at" not in obj:
        obj = dict(obj, updated_at=obj["added_at"])
    if obj["version"] != 1 or isinstance(obj["version"], bool):
        raise ValidationError("unsupported version")
    for key in ("id", "name", "source_url", "evidence_url", "notes", "labeled_by", "added_at", "updated_at"):
        if not isinstance(obj[key], str):
            raise ValidationError("%s must be text" % key)
    if obj["labeled_at"] is not None and not isinstance(obj["labeled_at"], str):
        raise ValidationError("labeled_at must be text or null")
    if obj["label"] not in (None,) + LABELS:
        raise ValidationError("bad label")
    if (obj["label"] is None) != (obj["labeled_at"] is None):
        raise ValidationError("label and labeled_at disagree")
    if not ID_RE.match(obj["id"]) or obj["id"] != stem:
        raise ValidationError("id does not match the file name")
    if obj["id"] != make_id(obj["source_url"]):
        raise ValidationError("id does not match the source URL")
    clean_input(obj["name"], obj["source_url"], obj["label"], obj["evidence_url"], obj["notes"])
    return obj


def serialise(record):
    return (json.dumps(record, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


class Store:
    def __init__(self, data_dir, on_write=None):
        self.data_dir = Path(data_dir)
        self.labels_dir = self.data_dir / "labels"
        self.corrupt_dir = self.data_dir / "corrupt"
        self.on_write = on_write
        self.lock = threading.Lock()
        self.duplicates_blocked = 0
        self._quarantined = set()
        self.labels_dir.mkdir(parents=True, exist_ok=True)
        self._deleted = self._load_deleted()
        for leftover in self.labels_dir.glob(TMP_PREFIX + "*"):
            try:
                leftover.unlink()
            except OSError:
                pass

    def _load_deleted(self):
        try:
            data = json.loads((self.data_dir / DELETED_FILE).read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError, RecursionError):
            return set()
        if not isinstance(data, list):
            return set()
        return {i for i in data if isinstance(i, str) and ID_RE.match(i)}

    def _save_deleted(self):
        data = (json.dumps(sorted(self._deleted), indent=2) + "\n").encode("utf-8")
        final = self.data_dir / DELETED_FILE
        tmp = self.data_dir / (TMP_PREFIX + "deleted-" + str(threading.get_ident()))
        try:
            with open(str(tmp), "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(str(tmp), str(final))
        except BaseException:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise

    def deleted_ids(self):
        with self.lock:
            return sorted(self._deleted)

    def _revive(self, label_id):
        if label_id in self._deleted:
            self._deleted.discard(label_id)
            try:
                self._save_deleted()
            except BaseException:
                self._deleted.add(label_id)
                raise

    def _path(self, label_id):
        return self.labels_dir / (label_id + ".json")

    def _write(self, record):
        data = serialise(record)
        final = self._path(record["id"])
        tmp = self.labels_dir / (TMP_PREFIX + record["id"] + "-" + str(threading.get_ident()))
        try:
            with open(str(tmp), "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(str(tmp), str(final))
        except BaseException:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise

    def _quarantine(self, path):
        try:
            info = path.stat()
            key = (path.name, info.st_size, info.st_mtime_ns)
            if key in self._quarantined:
                return
            self._quarantined.add(key)
            self.corrupt_dir.mkdir(parents=True, exist_ok=True)
            content = path.read_bytes()
            for existing in self.corrupt_dir.glob(path.name + ".*"):
                if existing.read_bytes() == content:
                    return
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            shutil.copyfile(str(path), str(self.corrupt_dir / (path.name + "." + stamp)))
        except OSError:
            pass

    def _scan(self):
        records, corrupt = {}, []
        for path in sorted(self.labels_dir.glob("*.json")):
            if path.name.startswith(TMP_PREFIX):
                continue
            try:
                obj = json.loads(path.read_text(encoding="utf-8"))
                records[path.stem] = check_record(obj, path.stem)
            except (OSError, ValueError, UnicodeError, RecursionError) as exc:
                corrupt.append({"file": path.name, "error": str(exc)[:200]})
                self._quarantine(path)
        return records, corrupt

    def read_all(self):
        with self.lock:
            records, corrupt = self._scan()
        return sorted(records.values(), key=lambda r: (r["added_at"], r["id"])), corrupt

    def get(self, label_id):
        with self.lock:
            return self._scan()[0].get(label_id)

    def _merge(self, existing, fields, labeled_by, keep_label_when_blank=False):
        now = now_iso()
        if existing is None:
            record = {
                "id": make_id(fields["source_url"]), "name": fields["name"],
                "source_url": fields["source_url"], "label": fields["label"],
                "evidence_url": fields["evidence_url"], "notes": fields["notes"],
                "labeled_by": labeled_by if fields["label"] else "",
                "added_at": now, "labeled_at": now if fields["label"] else None, "version": 1,
                "updated_at": now,
            }
            return record
        record = dict(existing)
        record.update(name=fields["name"], source_url=fields["source_url"])
        if not keep_label_when_blank:
            record.update(evidence_url=fields["evidence_url"], notes=fields["notes"])
        new_label = fields["label"]
        if new_label is None and keep_label_when_blank:
            new_label = existing["label"]
        if new_label != existing["label"]:
            record["label"] = new_label
            record["labeled_at"] = now if new_label else None
            record["labeled_by"] = labeled_by if new_label else ""
        if record == existing:
            return existing
        record["updated_at"] = now
        return record

    def upsert(self, name, source_url, label=None, evidence_url="", notes="", labeled_by="unknown", edit=False):
        fields = clean_input(name, source_url, label, evidence_url, notes)
        label_id = make_id(fields["source_url"])
        with self.lock:
            existing = self._scan()[0].get(label_id)
            if existing is not None and not edit:
                self.duplicates_blocked += 1
                return existing, False
            record = self._merge(existing, fields, labeled_by)
            if record is existing:
                return existing, False
            if existing is None:
                self._revive(label_id)
            self._write(record)
        self._notify()
        return record, existing is None

    def delete(self, label_id):
        if not ID_RE.match(label_id or ""):
            raise ValidationError("bad id", "id")
        with self.lock:
            if label_id not in self._deleted:
                self._deleted.add(label_id)
                try:
                    self._save_deleted()
                except BaseException:
                    self._deleted.discard(label_id)
                    raise
            path = self._path(label_id)
            try:
                path.unlink()
                removed = True
            except FileNotFoundError:
                removed = False
        if removed:
            self._notify()
        return removed

    def import_lines(self, text, labeled_by="unknown"):
        result = {"added": 0, "updated": 0, "skipped": 0, "errors": []}
        lines = text.splitlines()
        if len(lines) > IMPORT_MAX_LINES:
            raise ValidationError("import is limited to %d lines" % IMPORT_MAX_LINES)
        changed = False
        with self.lock:
            existing = self._scan()[0]
            for number, line in enumerate(lines, 1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    result["skipped"] += 1
                    continue
                try:
                    name, url, label = parse_import_line(stripped)
                    fields = clean_input(name, url, label)
                    label_id = make_id(fields["source_url"])
                    record = self._merge(existing.get(label_id), fields, labeled_by, keep_label_when_blank=True)
                    if label_id in existing and record == existing[label_id]:
                        result["updated"] += 1
                        continue
                    if label_id not in existing:
                        self._revive(label_id)
                    self._write(record)
                    changed = True
                    result["updated" if label_id in existing else "added"] += 1
                    existing[label_id] = record
                except ValidationError as exc:
                    result["errors"].append([number, str(exc)])
        if changed:
            self._notify()
        return result

    def stats(self, records=None):
        if records is None:
            records = self.read_all()[0]
        safe = sum(1 for r in records if r["label"] == "safe")
        unsafe = sum(1 for r in records if r["label"] == "unsafe")
        labeled = safe + unsafe
        floor = 0.3 * labeled
        return {
            "total": len(records), "labeled": labeled, "unlabeled": len(records) - labeled,
            "safe": safe, "unsafe": unsafe, "target": TARGET,
            "remaining_to_target": max(TARGET - labeled, 0),
            "balance_warning": labeled >= 20 and (safe < floor or unsafe < floor),
            "duplicates_blocked": self.duplicates_blocked,
        }

    def _notify(self):
        if self.on_write is not None:
            self.on_write()


def parse_import_line(line):
    if "|" in line:
        parts = [p.strip() for p in line.split("|")]
    elif "\t" in line:
        parts = [p.strip() for p in line.split("\t")]
    else:
        parts = [p.strip() for p in line.rsplit(",", 2)]
        if len(parts) == 3 and not parts[1].lower().startswith(("http://", "https://")):
            parts = [p.strip() for p in line.rsplit(",", 1)]
    if len(parts) == 2:
        parts.append("")
    if len(parts) != 3:
        raise ValidationError("expected: name | url | safe|unsafe|(blank)")
    return parts[0], parts[1], parts[2].lower()
