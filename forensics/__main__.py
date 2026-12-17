"""使用 python -m forensics 启动取证工具。"""

import argparse
from pathlib import Path
import sys

from .evidence import acquire, json_text, verify
from .png import METHODS
from .workflows import carve_png, recover_fat16


def main(argv=None):
    parser = argparse.ArgumentParser(description="数字取证工作台（离线镜像）")
    actions = parser.add_subparsers(dest="action", required=True, metavar="操作")
    verify_args = actions.add_parser("verify", help="计算或比对 SHA-256")
    verify_args.add_argument("image", type=Path)
    verify_args.add_argument("--sha256", metavar="HASH", help="参考 SHA-256")
    for name, title in (("acquire", "制作保全镜像和工作镜像"),
                        ("fat16", "搜索 FAT16 删除文件"),
                        ("png", "雕刻连续或碎片化 PNG")):
        command = actions.add_parser(name, help=title)
        command.add_argument("image", type=Path)
        command.add_argument("output", type=Path, help="待创建的输出目录，父目录必须存在")
        if name == "png":
            command.add_argument("--method", choices=METHODS, default="reorder")
            command.add_argument("--block-size", type=int, default=512)
            command.add_argument("--radius", type=int, default=15)
            command.add_argument("--max-blocks", type=int, default=8)
            command.add_argument("--max-states", type=int, default=100_000)
    actions.add_parser("gui", help="打开中文图形界面")
    args = parser.parse_args(argv)
    try:
        if args.action == "gui":
            from .desktop import launch
            launch()
            return 0
        if args.action == "verify":
            result = verify(args.image, args.sha256)
        elif args.action == "acquire":
            result = acquire(args.image, args.output)
        elif args.action == "fat16":
            result = recover_fat16(args.image, args.output)
        else:
            result = carve_png(args.image, args.output, method=args.method, block_size=args.block_size,
                               radius=args.radius, max_blocks=args.max_blocks, max_states=args.max_states)
    except (OSError, ValueError) as error:
        print(f"处理失败：{error}", file=sys.stderr)
        return 2
    print(json_text(result), end="")
    return 1 if result.get("matches") is False else 0


if __name__ == "__main__":
    raise SystemExit(main())
