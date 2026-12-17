"""生成合成材料，使用命令行端到端验证数字取证工作台。"""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
from random import Random
from struct import pack, pack_into
import subprocess
import sys
import zlib

ROOT = Path(__file__).resolve().parent
BLOCK = 512
ROOT_OFFSET = (1 + 2 * 32) * BLOCK
DATA_OFFSET = ROOT_OFFSET + 32 * BLOCK
FAT_OFFSETS = (BLOCK, 33 * BLOCK)
REFERENCE = b"DFR final project\r\nSingle-cluster FAT16 specimen\r\n"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_LAYOUT = (9, 3, 4, 11)


def fat_fixture():
    data = bytearray(8192 * BLOCK)
    data[:11] = b"\xeb\x3c\x90MSDOS5.0"
    pack_into("<HBHBHHBHHHII", data, 11, BLOCK, 1, 1, 2, 512, 8192, 0xf8, 32, 32, 64, 0, 0)
    pack_into("<BBBI11s8s", data, 36, 0x80, 0, 0x29, 0xA1000016, b"NO NAME    ", b"FAT16   ")
    data[510:512] = b"\x55\xaa"
    for offset in FAT_OFFSETS:
        pack_into("<4H", data, offset, 0xfff8, 0xffff, 0x0000, 0xffff)
    pack_into("<11sB14xHI", data, ROOT_OFFSET, b"\xe5ECORD  TXT", 0x20, 2, len(REFERENCE))
    pack_into("<11sB14xHI", data, ROOT_OFFSET + 32, b"KEEP    TXT", 0x20, 3, 4)
    data[DATA_OFFSET:DATA_OFFSET + len(REFERENCE)] = REFERENCE
    data[DATA_OFFSET + BLOCK:DATA_OFFSET + BLOCK + 4] = b"KEEP"
    return data


def png_chunk(kind, payload):
    return pack(">I", len(payload)) + kind + payload + pack(">I", zlib.crc32(kind + payload))


def png_fixture(overwrite=False):
    noise = Random(104729)
    header = png_chunk(b"IHDR", pack(">IIBBBBB", 28, 21, 8, 2, 0, 0, 0))
    raw = b"".join(b"\x00" + noise.randbytes(28 * 3) for _ in range(21))
    compressed = zlib.compress(raw, level=6)
    image_data = png_chunk(b"IDAT", compressed[:760]) + png_chunk(b"IDAT", compressed[760:])
    png = PNG_SIGNATURE + header + image_data + png_chunk(b"IEND", b"")
    assert len(PNG_LAYOUT) == (len(png) + BLOCK - 1) // BLOCK
    image = bytearray(Random("DFR final project PNG").randbytes(16 * BLOCK))
    for logical, disk in enumerate(PNG_LAYOUT):
        if overwrite and disk == 4:
            continue
        payload = png[logical * BLOCK:(logical + 1) * BLOCK]
        image[disk * BLOCK:disk * BLOCK + len(payload)] = payload
    return bytes(image), png


def digest(value):
    return sha256(value).hexdigest()


def cli(*args, expected_code=0):
    run = subprocess.run([sys.executable, "-m", "forensics", *map(str, args)],
                         cwd=ROOT, env=os.environ | {"PYTHONUTF8": "1"},
                         capture_output=True, text=True, encoding="utf-8")
    assert run.returncode == expected_code, (args, run.returncode, run.stderr)
    return json.loads(run.stdout) if run.stdout else None


def demo(folder):
    folder = folder.resolve()
    folder.mkdir()
    tests = {}
    fat = fat_fixture()
    fat_hash = digest(fat)
    source = folder / "fat16-source.img"
    source.write_bytes(fat)
    (folder / "reference.txt").write_bytes(REFERENCE)
    acquisition = folder / "acquisition"
    manifest = cli("acquire", source, acquisition)
    assert manifest == json.loads((acquisition / "manifest.json").read_bytes())
    assert all((acquisition / name).read_bytes() == fat for name in ("master.img", "working.img"))
    assert manifest["source"]["sha256"] == fat_hash and manifest["source_unchanged"]
    tests["acquisition"] = {"bytes": len(fat), "sha256": fat_hash}
    work = acquisition / "working.img"
    assert cli("verify", work, "--sha256", fat_hash)["matches"]
    modified = folder / "fat16-altered.img"
    modified_data = bytearray(fat)
    modified_data[DATA_OFFSET] ^= 0xff
    modified.write_bytes(modified_data)
    assert cli("verify", modified, "--sha256", fat_hash, expected_code=1)["matches"] is False
    tests["integrity"] = {"working_matches": True, "altered_matches": False,
                          "altered_sha256": digest(modified_data)}

    fat_output = folder / "fat16-results"
    fat_report = cli("fat16", work, fat_output)
    assert fat_report == json.loads((fat_output / "report.json").read_bytes())
    finding, = fat_report["findings"]
    recovered = (fat_output / finding["export"]["file"]).read_bytes()
    assert finding["status"] == "candidate-exported" and recovered == REFERENCE
    assert finding["export"]["sha256"] == digest(REFERENCE)
    tests["fat16"] = {"entry_offset": finding["entry_offset"], "data_offset": finding["data_offset"],
                      "cluster": finding["first_cluster"], "bytes": len(recovered),
                      "sha256": digest(recovered), "exact": True}
    control_output = folder / "fat16-overwrite"
    control, = cli("fat16", modified, control_output)["findings"]
    control_bytes = (control_output / control["export"]["file"]).read_bytes()
    assert control["status"] == "candidate-exported" and control_bytes != REFERENCE
    tests["fat16_overwrite"] = {"status": control["status"], "exact": False}

    allocated = folder / "fat16-allocated.img"
    allocated_data = bytearray(fat)
    for offset in FAT_OFFSETS:
        pack_into("<H", allocated_data, offset + 4, 0xffff)
    allocated.write_bytes(allocated_data)
    allocated_result, = cli("fat16", allocated, folder / "fat16-allocated-results")["findings"]
    assert allocated_result["status"] == "cluster-not-free" and "export" not in allocated_result
    tests["fat16_allocated"] = {"status": allocated_result["status"]}

    png_source = folder / "png-reordered.img"
    png_image, png_reference = png_fixture()
    png_source.write_bytes(png_image)
    (folder / "reference.png").write_bytes(png_reference)
    for method in ("contiguous", "one-gap", "reorder"):
        output = folder / f"png-{method}"
        report = cli("png", png_source, output, "--method", method)
        assert report == json.loads((output / "report.json").read_bytes())
        finding, = report["findings"]
        assert report["source_unchanged"] and report["source"]["sha256"] == digest(png_image)
        record = {"status": finding["status"], "states": finding["examined"]}
        if method == "reorder":
            assert finding["status"] == "recovered" and tuple(finding["block_order"]) == PNG_LAYOUT
            data = (output / finding["export"]["file"]).read_bytes()
            assert data == png_reference and finding["export"]["sha256"] == digest(data)
            record.update(block_order=finding["block_order"], bytes=len(data), sha256=digest(data), exact=True)
        else:
            assert finding["status"] == "no-match" and "export" not in finding
        tests[f"png_{method}"] = record
    overwritten, _ = png_fixture(overwrite=True)
    broken = folder / "png-overwritten.img"
    broken.write_bytes(overwritten)
    finding, = cli("png", broken, folder / "png-overwritten-results")["findings"]
    assert finding["status"] == "no-match" and "export" not in finding
    tests["png_overwrite"] = {"status": finding["status"], "states": finding["examined"]}
    limited, = cli("png", png_source, folder / "png-budget-results", "--max-states", "4")["findings"]
    assert limited["status"] == "budget-exhausted" and limited["examined"] == 4
    tests["png_budget"] = {"status": limited["status"], "states": limited["examined"]}

    bad_output = folder / "invalid-volume-results"
    cli("fat16", png_source, bad_output, expected_code=2)
    assert not bad_output.exists()
    cli("acquire", source, acquisition, expected_code=2)
    assert json.loads((acquisition / "manifest.json").read_bytes()) == manifest
    assert source.read_bytes() == fat and work.read_bytes() == fat and png_source.read_bytes() == png_image
    tests["safety"] = {"existing_output_preserved": True, "failed_output_removed": True, "inputs_unchanged": True}

    result = {"environment": f"{platform.system()}, Python {platform.python_version()}, zlib {zlib.ZLIB_RUNTIME_VERSION}",
              "tests": tests}
    (folder / "demo-summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, nargs="?", default=Path("demo-run"))
    demo(parser.parse_args().folder)
