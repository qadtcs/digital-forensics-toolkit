# 数字取证工作台

面向课程实验的离线镜像工具。提供镜像采集、SHA-256 校验、FAT16 删除文件候选导出和 PNG 碎片雕刻。核心功能使用 Python 3.10 或更新版本的标准库。图形界面需要 Python 发行版包含 Tcl/Tk。

## 图形界面

```text
python -m forensics gui
```

在项目根目录运行。选择操作和输入镜像。采集与导出操作需要一个尚不存在的输出目录，父目录须已存在。完整性校验可填入参考 SHA-256。PNG 操作可设置搜索模式、块大小、搜索半径、最大深度和候选验证次数上限。

## 命令行与演示

```text
python demo.py demo-run
python -m forensics verify demo-run/acquisition/working.img
python -m forensics acquire demo-run/fat16-source.img second-acquisition
python -m forensics fat16 demo-run/acquisition/working.img second-fat16
python -m forensics png demo-run/png-reordered.img second-png --method reorder
```

`demo.py` 用固定随机种子的合成数据，调用软件的真实命令行入口，对采集、校验、两类恢复、覆盖对照、候选次数上限和输出保护进行检查。首次运行用新的目录名，结果汇总写入该目录中的 `demo-summary.json`。也可以运行 `python -m forensics --help` 查看入口。

- `verify` 输出镜像的记录。提供 `--sha256` 时，比对不一致返回退出码 1。
- `acquire` 写出 `master.img`、`working.img` 与 `manifest.json`。源文件和输出副本均核对长度和 SHA-256。
- `fat16` 读取镜像起点处的 FAT16 卷，检查根目录中的删除目录项。对 FAT 标记为空闲且大小位于单簇内的候选，按目录项偏移命名并导出字节。原始首字符、文件名和内容均需结合来源验证。
- `png` 支持 `contiguous`、`one-gap`、`reorder` 三种模式。每个对齐头块返回首个结构校验通过的结果，或记录 `no-match`、`budget-exhausted`。支持不超过 32 MiB 的块对齐镜像，以及仅由 IHDR、连续 IDAT、IEND 构成的非隔行 8 位 RGB PNG。
- 检查和导出记录写入 `report.json`，包含源镜像 SHA-256、UTC 时间、命中的数据位置、恢复状态以及导出文件 SHA-256。已存在的输出目录受保护，操作错误返回退出码 2。

工具处理已保存的普通文件。FAT16 原型面向无分区偏移的卷镜像、短文件名和单簇数据。历史内容是否完好需要独立证据，尤其是目录项仍存在而数据已被覆盖的情况。
