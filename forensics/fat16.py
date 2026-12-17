"""从 FAT16 卷根目录提取仍指向空闲单簇的删除文件候选。"""

from dataclasses import dataclass
from struct import unpack_from


def uint16(data, offset):
    return unpack_from("<H", data, offset)[0]


def get_bytes(stream, offset, count):
    stream.seek(offset)
    data = stream.read(count)
    if len(data) != count:
        raise ValueError("镜像提前结束。")
    return data


@dataclass(frozen=True)
class Layout:
    bytes_per_sector: int
    fat_offsets: tuple[int, ...]
    root_offset: int
    root_entries: int
    data_offset: int
    cluster_bytes: int
    data_clusters: int


def parse_layout(stream, image_size):
    boot = get_bytes(stream, 0, 512)
    sector = uint16(boot, 11)
    per_cluster = boot[13]
    reserved = uint16(boot, 14)
    fats = boot[16]
    entries = uint16(boot, 17)
    total_sectors = uint16(boot, 19) or unpack_from("<I", boot, 32)[0]
    fat_sectors = uint16(boot, 22)
    if (boot[510:512] != b"\x55\xaa" or sector not in (512, 1024, 2048, 4096)
            or per_cluster not in (1, 2, 4, 8, 16, 32, 64, 128)
            or not reserved or fats not in (1, 2) or not entries or not fat_sectors):
        raise ValueError("镜像起点未识别到可用的 FAT16 卷参数。")
    root_sectors = (entries * 32 + sector - 1) // sector
    root_start = reserved + fats * fat_sectors
    data_start = root_start + root_sectors
    data_clusters = (total_sectors - data_start) // per_cluster
    if (not 4085 <= data_clusters < 65525 or total_sectors * sector > image_size
            or (data_clusters + 2) * 2 > sector * fat_sectors):
        raise ValueError("簇数、FAT 大小或卷长度与 FAT16 参数不符。")
    fat_offsets = tuple((reserved + index * fat_sectors) * sector for index in range(fats))
    return Layout(sector, fat_offsets, root_start * sector, entries,
                  data_start * sector, sector * per_cluster, data_clusters)


def deleted_entries(stream, layout):
    root = get_bytes(stream, layout.root_offset, layout.root_entries * 32)
    for index in range(layout.root_entries):
        entry = root[index * 32:index * 32 + 32]
        if entry[0] == 0:
            break
        if entry[0] != 0xE5 or entry[11] & 0x18:
            continue
        name = entry[1:8].rstrip().decode("ascii", errors="replace")
        suffix = entry[8:11].rstrip().decode("ascii", errors="replace")
        cluster, size = unpack_from("<HI", entry, 26)
        offset = layout.root_offset + index * 32
        result = {"entry_offset": offset, "name_hint": "?" + name + ("." + suffix if suffix else ""),
                  "first_cluster": cluster, "bytes": size}
        if not 0 < size <= layout.cluster_bytes or not 2 <= cluster < min(layout.data_clusters + 2, 0xFFF0):
            yield result | {"status": "unsupported-entry"}, None
            continue
        fat_values = [uint16(get_bytes(stream, where + 2 * cluster, 2), 0) for where in layout.fat_offsets]
        result["fat_values"] = fat_values
        if any(fat_values):
            yield result | {"status": "cluster-not-free"}, None
            continue
        start = layout.data_offset + (cluster - 2) * layout.cluster_bytes
        yield result | {"status": "candidate-exported", "data_offset": start}, get_bytes(stream, start, size)
