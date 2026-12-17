"""镜像哈希、复制和结果文件的安全写入。"""

from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

CHUNK_BYTES = 1024 * 1024


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def digest_stream(stream):
    stream.seek(0)
    digest = sha256()
    for chunk in iter(lambda: stream.read(CHUNK_BYTES), b""):
        digest.update(chunk)
    return digest.hexdigest()


def require_regular_file(path):
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("请选择已保存的普通镜像文件。")


@contextmanager
def read_image(path):
    require_regular_file(path)
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        if _stamp(before) != _stamp(path.stat()):
            raise ValueError("打开镜像时文件发生变化。")
        yield stream, before.st_size
        if _stamp(before) != _stamp(os.fstat(stream.fileno())) or _stamp(before) != _stamp(path.stat()):
            raise ValueError("处理期间镜像状态发生变化，结果已取消。")


@contextmanager
def checked_image(path):
    with read_image(path) as (stream, size):
        digest = digest_stream(stream)
        yield stream, size, digest
        if digest_stream(stream) != digest:
            raise ValueError("处理前后镜像的 SHA-256 不一致。")


def hash_image(path):
    with read_image(path) as (stream, size):
        return digest_stream(stream), size


def record(operation, path, size, digest, **details):
    return {
        "schema_version": 1,
        "operation": operation,
        "recorded_at_utc": utc_now(),
        "source": {"file": path.name, "bytes": size, "sha256": digest},
        **details,
    }


def json_text(payload):
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


class NewOutput:
    """Require a new directory and roll back only files created by this run."""

    def __init__(self, path):
        self.path = path
        self.created_files = []

    def __enter__(self):
        self.path.mkdir()
        return self

    @contextmanager
    def open(self, filename):
        if Path(filename).name != filename or filename in ("", ".", ".."):
            raise ValueError("非法的导出文件名。")
        target = self.path / filename
        with target.open("xb") as stream:
            self.created_files.append(target)
            yield stream

    def write(self, filename, content):
        with self.open(filename) as stream:
            stream.write(content)

    def write_json(self, filename, payload):
        self.write(filename, json_text(payload).encode("utf-8"))

    def __exit__(self, error_type, *_):
        if error_type is not None:
            for path in reversed(self.created_files):
                path.unlink(missing_ok=True)
            try:
                self.path.rmdir()
            except OSError:
                pass


def verify(path, expected=None):
    if expected is not None and re.fullmatch(r"[a-fA-F0-9]{64}", expected) is None:
        raise ValueError("参考 SHA-256 必须是 64 位十六进制字符串。")
    value, size = hash_image(path)
    matches = None if expected is None else value == expected.lower()
    return record("verify", path, size, value, expected_sha256=expected, matches=matches)


def acquire(path, output):
    with NewOutput(output) as writer:
        with checked_image(path) as (stream, size, value):
            stream.seek(0)
            with writer.open("master.img") as master:
                for chunk in iter(lambda: stream.read(CHUNK_BYTES), b""):
                    master.write(chunk)
            with (output / "master.img").open("rb") as master:
                with writer.open("working.img") as working:
                    for chunk in iter(lambda: master.read(CHUNK_BYTES), b""):
                        working.write(chunk)
            copies = {}
            for name in ("master.img", "working.img"):
                copy_digest, copy_size = hash_image(output / name)
                if (copy_digest, copy_size) != (value, size):
                    raise ValueError(f"{name} 与源镜像的长度或 SHA-256 不一致。")
                copies[name] = {"bytes": copy_size, "sha256": copy_digest}
        manifest = record("acquire", path, size, value, copies=copies, source_unchanged=True)
        writer.write_json("manifest.json", manifest)
    return manifest
