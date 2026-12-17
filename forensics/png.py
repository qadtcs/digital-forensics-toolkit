"""在原始磁盘块中搜索结构和内容通过校验的 PNG 候选。"""

from dataclasses import dataclass
from struct import unpack_from
import zlib

SIGNATURE = b"\x89PNG\r\n\x1a\n"
METHODS = ("contiguous", "one-gap", "reorder")
MAX_IMAGE_BYTES = 32 * 1024 * 1024
MAX_FILTERED_BYTES = 1024 * 1024
INCOMPLETE = 0


def end_of_png(data, max_file_bytes):
    """无效返回 None，前缀未完成返回零，通过校验后返回 IEND 末尾偏移。"""
    if not data.startswith(SIGNATURE):
        return None
    position = len(SIGNATURE)
    idat = bytearray()
    saw_idat = False
    while position + 8 <= len(data):
        size, chunk = unpack_from(">I4s", data, position)
        if position == len(SIGNATURE):
            if chunk != b"IHDR" or size != 13:
                return None
        elif chunk == b"IEND":
            if not saw_idat or size != 0:
                return None
        elif chunk != b"IDAT":
            return None

        end = position + 12 + size
        if end > max_file_bytes:
            return None
        if end > len(data):
            return INCOMPLETE
        checksum = unpack_from(">I", data, end - 4)[0]
        if zlib.crc32(data[position + 4:end - 4]) != checksum:
            return None
        payload = data[position + 8:end - 4]
        if chunk == b"IHDR":
            width, height, depth, color, comp, filt, interlace = unpack_from(">IIBBBBB", payload)
            if (depth, color, comp, filt, interlace) != (8, 2, 0, 0, 0):
                return None
            stride = 1 + 3 * width
            if not width or not height or stride * height > MAX_FILTERED_BYTES:
                return None
        elif chunk == b"IDAT":
            saw_idat = True
            idat.extend(payload)
        else:
            expected = stride * height
            decoder = zlib.decompressobj()
            try:
                pixels = decoder.decompress(idat, expected + 1)
            except zlib.error:
                return None
            if len(pixels) != expected or not decoder.eof or decoder.unused_data:
                return None
            if any(value > 4 for value in pixels[::stride]):
                return None
            return end
        position = end
    return INCOMPLETE


@dataclass
class Result:
    header: int
    status: str
    examined: int
    blocks: tuple[int, ...] = ()
    data: bytes | None = None


def candidate_blocks(last, low, high, method, gap_used):
    if last + 1 <= high:
        yield last + 1
    if method == "one-gap" and not gap_used:
        yield from range(last + 2, high + 1)
    if method == "reorder":
        yield from (index for index in range(low, high + 1) if index != last + 1)


def carve(image, *, method="reorder", block_size=512, radius=15, max_blocks=8, max_states=100_000):
    """扫描对齐的 PNG 文件头，按物理地址顺序为每个头块返回一条结果。"""
    if method not in METHODS:
        raise ValueError("不支持的搜索模式。")
    if not 64 <= block_size <= 4096 or not 0 <= radius <= 256:
        raise ValueError("块大小应为 64 至 4096 字节，半径应为 0 至 256 块。")
    if not 1 <= max_blocks <= 32 or not 1 <= max_states <= 1_000_000:
        raise ValueError("深度应为 1 至 32 块，每个头块的验证上限应为 1 至 1,000,000。")
    if not image or len(image) > MAX_IMAGE_BYTES or len(image) % block_size:
        raise ValueError("镜像应为非空、块对齐的文件，大小不得超过 32 MiB。")

    number_of_blocks = len(image) // block_size
    max_file_bytes = max_blocks * block_size

    def block(index):
        start = index * block_size
        return image[start:start + block_size]

    for header in range(number_of_blocks):
        prefix = block(header)
        if not prefix.startswith(SIGNATURE):
            continue
        low = max(0, header - radius)
        high = min(number_of_blocks - 1, header + radius)
        examined = 0
        # 每层保存迭代器，按需生成分支。
        def extensions(data, path, gap_used):
            for index in candidate_blocks(path[-1], low, high, method, gap_used):
                if index not in path:
                    yield data + block(index), (*path, index), gap_used or index != path[-1] + 1

        levels = [iter([(prefix, (header,), False)])]
        while levels:
            trial = next(levels[-1], None)
            if trial is None:
                levels.pop()
                continue
            if examined == max_states:
                yield Result(header, "budget-exhausted", examined)
                break
            data, path, gap_used = trial
            examined += 1
            end = end_of_png(data, max_file_bytes)
            if end:
                yield Result(header, "recovered", examined, path, data[:end])
                break
            if end == INCOMPLETE and len(path) < max_blocks:
                levels.append(extensions(data, path, gap_used))
        else:
            yield Result(header, "no-match", examined)
