"""中文 Tkinter 工作台。后台线程运行镜像操作，主线程负责界面。"""

from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, font, ttk

from .evidence import acquire, json_text, verify
from .workflows import carve_png, recover_fat16


OPERATIONS = {
    "镜像采集": ("acquire", "复制源镜像，核对保全镜像与工作镜像的 SHA-256。"),
    "完整性校验": ("verify", "计算镜像 SHA-256，也可输入参考值比对。"),
    "FAT16 删除恢复": ("fat16", "从 FAT16 根目录导出可读取的单簇删除文件候选。"),
    "PNG 乱序雕刻": ("png", "在原始镜像内搜索磁盘块，用 PNG 结构验证拼接结果。"),
}
class Workbench:
    def __init__(self, root):
        self.root = root
        self.worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="forensics")
        self.pending = None
        self.operation = tk.StringVar(value="镜像采集")
        self.source = tk.StringVar()
        self.output = tk.StringVar()
        self.expected = tk.StringVar()
        self.summary = tk.StringVar()
        self.status = tk.StringVar(value="请选择输入镜像。")
        self.method = tk.StringVar(value="reorder")
        self.settings = {name: tk.StringVar(value=value) for name, value in
                         (("块大小", "512"), ("半径", "15"), ("深度", "8"), ("验证上限", "100000"))}

        root.title("数字取证工作台")
        root.geometry("900x680")
        root.minsize(730, 590)
        root.protocol("WM_DELETE_WINDOW", self.close)
        available = set(font.families(root))
        self.ui_font = "Microsoft YaHei UI" if "Microsoft YaHei UI" in available else font.nametofont("TkDefaultFont").actual("family")
        compound = ttk.Style(root)
        if "clam" in compound.theme_names():
            compound.theme_use("clam")
        compound.configure(".", font=(self.ui_font, 10))
        compound.configure("Title.TLabel", font=(self.ui_font, 19, "bold"), foreground="#152D43")
        compound.configure("Hint.TLabel", foreground="#486277")
        compound.configure("Run.TButton", foreground="white", background="#245878", padding=(18, 7))
        compound.map("Run.TButton", background=[("disabled", "#657989"), ("active", "#1B4866")])

        frame = ttk.Frame(root, padding=24)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(8, weight=1)
        ttk.Label(frame, text="数字取证工作台", style="Title.TLabel").grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(frame, text="操作").grid(row=1, column=0, sticky="w", pady=(16, 4))
        self.selector = ttk.Combobox(frame, textvariable=self.operation, values=tuple(OPERATIONS), state="readonly")
        self.selector.grid(row=1, column=1, columnspan=2, sticky="ew", pady=(16, 4))
        self.selector.bind("<<ComboboxSelected>>", self.change_operation)
        ttk.Label(frame, textvariable=self.summary, style="Hint.TLabel").grid(row=2, column=1, columnspan=2, sticky="w", pady=(0, 12))
        ttk.Label(frame, text="输入镜像").grid(row=3, column=0, padx=(0, 12), sticky="w")
        ttk.Entry(frame, textvariable=self.source).grid(row=3, column=1, sticky="ew")
        ttk.Button(frame, text="选择文件", command=self.choose_source).grid(row=3, column=2, padx=(8, 0))

        self.extra = ttk.Frame(frame)
        self.extra.grid(row=4, column=0, columnspan=3, sticky="ew", pady=(9, 0))
        self.extra.columnconfigure(1, weight=1)
        self.extra_label = ttk.Label(self.extra)
        self.extra_label.grid(row=0, column=0, sticky="w", padx=(0, 12))
        self.extra_field = ttk.Entry(self.extra)
        self.extra_field.grid(row=0, column=1, sticky="ew")
        self.output_button = ttk.Button(self.extra, text="选择父目录", command=self.choose_output)
        self.output_button.grid(row=0, column=2, padx=(8, 0))

        self.png_settings = ttk.Frame(frame)
        self.png_settings.grid(row=5, column=0, columnspan=3, sticky="ew", pady=(10, 0))
        ttk.Label(self.png_settings, text="模式").pack(side="left", padx=(0, 4))
        ttk.Combobox(self.png_settings, textvariable=self.method, values=("reorder", "one-gap", "contiguous"),
                     state="readonly", width=11).pack(side="left", padx=(0, 10))
        for name, variable in self.settings.items():
            ttk.Label(self.png_settings, text=name).pack(side="left", padx=(0, 4))
            ttk.Entry(self.png_settings, textvariable=variable, width=7).pack(side="left", padx=(0, 10))

        self.run_button = ttk.Button(frame, text="开始处理", style="Run.TButton", command=self.start)
        self.run_button.grid(row=6, column=0, sticky="w", pady=16)
        ttk.Label(frame, textvariable=self.status, style="Hint.TLabel", wraplength=660).grid(row=6, column=1, columnspan=2, sticky="w", padx=(8, 0))
        ttk.Label(frame, text="结构化结果").grid(row=7, column=0, columnspan=3, sticky="w", pady=(0, 5))
        result_box = ttk.Frame(frame)
        result_box.grid(row=8, column=0, columnspan=3, sticky="nsew")
        self.result = tk.Text(result_box, wrap="word", state="disabled", padx=12, pady=10,
                              font=("Consolas", 10), background="#142433", foreground="#E7F1F8",
                              relief="flat", selectbackground="#32698B")
        scrollbar = ttk.Scrollbar(result_box, command=self.result.yview)
        self.result.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.result.pack(side="left", fill="both", expand=True)
        self.change_operation()

    def change_operation(self, _=None):
        key, description = OPERATIONS[self.operation.get()]
        self.summary.set(description)
        self.extra_label.configure(text="参考哈希" if key == "verify" else "输出目录")
        self.extra_field.configure(textvariable=self.expected if key == "verify" else self.output)
        if key == "verify":
            self.output_button.grid_remove()
        else:
            self.output_button.grid()
            if self.source.get():
                self.default_output(Path(self.source.get()).parent)
        if key == "png":
            self.png_settings.grid()
        else:
            self.png_settings.grid_remove()

    def default_output(self, parent):
        key = OPERATIONS[self.operation.get()][0]
        suffix = {"acquire": "acquisition", "fat16": "fat16-results", "png": "png-results"}[key]
        source = Path(self.source.get())
        self.output.set(str(parent / f"{source.stem}-{suffix}"))

    def choose_source(self):
        filename = filedialog.askopenfilename(parent=self.root, title="选择源镜像")
        if filename:
            self.source.set(filename)
            if OPERATIONS[self.operation.get()][0] != "verify":
                self.default_output(Path(filename).parent)

    def choose_output(self):
        parent = filedialog.askdirectory(parent=self.root, title="选择用于创建新输出目录的父目录")
        if parent:
            self.default_output(Path(parent))

    def task(self):
        if not self.source.get().strip():
            raise ValueError("请选择输入镜像。")
        source = Path(self.source.get().strip())
        key = OPERATIONS[self.operation.get()][0]
        if key == "verify":
            return partial(verify, source, self.expected.get().strip() or None)
        if not self.output.get().strip():
            raise ValueError("请填写新输出目录。")
        output = Path(self.output.get().strip())
        if key == "acquire":
            return partial(acquire, source, output)
        if key == "fat16":
            return partial(recover_fat16, source, output)
        try:
            block, radius, depth, budget = (int(value.get()) for value in self.settings.values())
        except ValueError as error:
            raise ValueError("PNG 搜索参数必须是整数。") from error
        return partial(carve_png, source, output, method=self.method.get(), block_size=block,
                       radius=radius, max_blocks=depth, max_states=budget)

    def display(self, text):
        self.result.configure(state="normal")
        self.result.delete("1.0", "end")
        self.result.insert("1.0", text)
        self.result.configure(state="disabled")

    def start(self):
        try:
            task = self.task()
        except ValueError as error:
            self.status.set(str(error))
            return
        self.run_button.state(["disabled"])
        self.selector.state(["disabled"])
        self.status.set("正在读取镜像并检查结果。")
        self.display("")
        self.pending = self.worker.submit(task)
        self.root.after(50, self.poll)

    def poll(self):
        if not self.pending.done():
            self.root.after(50, self.poll)
            return
        try:
            result = self.pending.result()
        except (ValueError, OSError) as error:
            self.status.set("处理失败")
            self.display(str(error))
        else:
            self.status.set("校验不一致" if result.get("matches") is False else "处理完成")
            self.display(json_text(result))
        finally:
            self.pending = None
            self.run_button.state(["!disabled"])
            self.selector.state(["!disabled"])

    def close(self):
        if self.pending is not None:
            self.status.set("正在完成当前操作，结束后可关闭窗口。")
            return
        self.worker.shutdown(wait=False)
        self.root.destroy()


def launch():
    root = tk.Tk()
    Workbench(root)
    root.mainloop()
