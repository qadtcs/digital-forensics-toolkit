"""命令行和图形界面共用的检查与导出流程。"""

from dataclasses import asdict
from hashlib import sha256

from .evidence import NewOutput, checked_image, record, require_regular_file
from .fat16 import deleted_entries, parse_layout
from .png import MAX_IMAGE_BYTES, carve


def _export(writer, filename, payload):
    writer.write(filename, payload)
    return {"file": filename, "sha256": sha256(payload).hexdigest()}


def recover_fat16(path, output):
    with NewOutput(output) as writer:
        with checked_image(path) as (stream, size, digest):
            layout = parse_layout(stream, size)
            findings = []
            for item, payload in deleted_entries(stream, layout):
                if payload is not None:
                    item["export"] = _export(writer, f"deleted_{item['entry_offset']:08x}.bin", payload)
                findings.append(item)
        report = record("fat16", path, size, digest, source_unchanged=True,
                        layout=asdict(layout), findings=findings)
        writer.write_json("report.json", report)
    return report


def carve_png(path, output, *, method="reorder", block_size=512, radius=15, max_blocks=8, max_states=100_000):
    require_regular_file(path)
    if path.stat().st_size > MAX_IMAGE_BYTES:
        raise ValueError("PNG 原型支持不超过 32 MiB 的镜像文件。")
    options = {"method": method, "block_size": block_size, "radius": radius,
               "max_blocks": max_blocks, "max_states": max_states}
    with NewOutput(output) as writer:
        with checked_image(path) as (stream, size, digest):
            stream.seek(0)
            image = stream.read(MAX_IMAGE_BYTES + 1)
            findings = []
            for result in carve(image, **options):
                item = {"header_block": result.header, "status": result.status,
                        "examined": result.examined, "block_order": list(result.blocks)}
                if result.data is not None:
                    item["bytes"] = len(result.data)
                    item["export"] = _export(writer, f"recovered_{result.header}.png", result.data)
                findings.append(item)
        report = record("png", path, size, digest, source_unchanged=True,
                        search=options, header_count=len(findings), findings=findings)
        writer.write_json("report.json", report)
    return report
