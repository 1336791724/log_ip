#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
网站日志分析工具 - GUI版 (V14.0 - 显示日志路径)
特性：
1. 左侧面板顶部显示当前分析的日志文件完整路径。
2. 自动识别 IIS/Nginx/Apache 格式。
3. 支持 URL 流式下载 & 本地文件分析。
4. 全面板复制 + 自定义图标。
5. 修复 PAGE_SIZE 全局变量问题。
"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import threading
import re
import os
from collections import Counter
from ipaddress import IPv4Address, IPv4Network
import pyperclip
import requests

# ========================
# 全局配置区域
# ========================
PAGE_SIZE = 100  # 确保这里定义了 PAGE_SIZE
CHUNK_SIZE = 8192

# ========================
# 日志格式定义与正则
# ========================

REGEX_APACHE_NGINX = re.compile(
    r'^(\d+\.\d+\.\d+\.\d+)\s+'
    r'.*?\[(.*?)\]\s+'
    r'"(\w+)\s+([^\s"]+)[^"]*"\s+'
    r'(\d{3})\s+'
    r'(\d+|-)'
)

REGEX_IIS_SIMPLE = re.compile(r'^\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}')


def detect_log_format(file_path_or_lines):
    lines = []
    if isinstance(file_path_or_lines, str):
        try:
            with open(file_path_or_lines, 'r', encoding='utf-8', errors='ignore') as f:
                for i, line in enumerate(f):
                    if i > 20: break
                    stripped = line.strip()
                    if stripped and not stripped.startswith('#'):
                        lines.append(stripped)
        except Exception:
            return 'unknown'
    else:
        lines = file_path_or_lines

    apache_count = 0
    iis_count = 0

    for line in lines:
        if REGEX_APACHE_NGINX.match(line):
            apache_count += 1
        elif REGEX_IIS_SIMPLE.match(line):
            iis_count += 1

    if apache_count > iis_count:
        return 'apache'
    elif iis_count > apache_count:
        return 'iis'
    else:
        return 'unknown'


def parse_line_apache(line):
    match = REGEX_APACHE_NGINX.match(line.strip())
    if match:
        ip = match.group(1)
        try:
            IPv4Address(ip)
        except ValueError:
            return None
        return {
            'ip': ip,
            'timestamp': match.group(2),
            'method': match.group(3),
            'url': match.group(4),
            'status': int(match.group(5)),
            'size': int(match.group(6)) if match.group(6) != '-' else 0,
            'raw_ua': line
        }
    return None


def parse_line_iis(line):
    parts = line.split()
    if len(parts) < 10:
        return None

    try:
        date_part = parts[0]
        time_part = parts[1]
        method = parts[3]
        uri_stem = parts[4]
        client_ip = parts[8]

        status_code = 0
        ua = ""

        if len(parts) > 10:
            try:
                status_code = int(parts[10])
                ua_parts = parts[9:-5]
                ua = " ".join(ua_parts) if ua_parts else parts[9]
            except (ValueError, IndexError):
                pass

        try:
            IPv4Address(client_ip)
        except ValueError:
            return None

        timestamp = f"{date_part} {time_part}"

        return {
            'ip': client_ip,
            'timestamp': timestamp,
            'method': method,
            'url': uri_stem,
            'status': status_code,
            'size': 0,
            'raw_ua': ua
        }

    except Exception:
        return None


def get_subnet_24(ip_str):
    try:
        ip = IPv4Address(ip_str)
        network = IPv4Network(f"{ip}/24", strict=False)
        return str(network)
    except Exception:
        return None


# ========================
# 后台任务逻辑
# ========================

class LogProcessor:
    def __init__(self, log_type='auto'):
        self.subnet_counter = Counter()
        self.url_counter = Counter()
        self.ip_counter = Counter()
        self.ua_spider_counter = Counter()
        self.all_records = []
        self.parsed_lines = 0
        self.detected_type = log_type

        self.SPIDER_UA_KEYWORDS = {
            'Baiduspider': 'Baidu', 'Googlebot': 'Googlebot', 'bingbot': 'BingBot',
            'YisouSpider': 'YisouSpider', 'Sogou web spider': 'Sogou',
            'DotBot': 'DotBot', 'Bytespider': 'Bytespider', 'Amazonbot': 'Amazonbot'
        }

    def process_line(self, line):
        record = None
        if self.detected_type == 'apache':
            record = parse_line_apache(line)
        elif self.detected_type == 'iis':
            record = parse_line_iis(line)
        else:
            record = parse_line_apache(line)
            if not record:
                record = parse_line_iis(line)

        if record:
            self.parsed_lines += 1
            if len(self.all_records) < 5000:
                self.all_records.append(record)

            subnet = get_subnet_24(record['ip'])
            if subnet: self.subnet_counter[subnet] += 1

            self.url_counter[record['url']] += 1
            self.ip_counter[record['ip']] += 1

            ua_str = record.get('raw_ua', '') or line
            for keyword, name in self.SPIDER_UA_KEYWORDS.items():
                if keyword.lower() in ua_str.lower():
                    self.ua_spider_counter[name] += 1
                    break

    def get_result(self):
        return {
            'total': self.parsed_lines,
            'parsed': self.parsed_lines,
            'subnets': self.subnet_counter.most_common(),
            'urls': self.url_counter.most_common(),
            'ips': self.ip_counter.most_common(),
            'spiders': self.ua_spider_counter.most_common(),
            'all_records': self.all_records,
            'detected_type': self.detected_type
        }


def stream_download_and_analyze(url, callback, progress_callback, status_callback):
    status_callback("正在下载样本以检测格式...", "orange")
    try:
        head_resp = requests.head(url, timeout=10)
        total_size = int(head_resp.headers.get('content-length', 0))
    except:
        total_size = 0

    buffer = ""
    downloaded_size = 0
    detected_type = 'auto'
    sample_lines = []
    processor = None

    try:
        response = requests.get(url, stream=True, timeout=30)
        response.raise_for_status()

        for chunk in response.iter_content(chunk_size=CHUNK_SIZE):
            if chunk:
                buffer += chunk.decode('utf-8', errors='ignore')
                downloaded_size += len(chunk)

                if not processor:
                    while '\n' in buffer and len(sample_lines) < 20:
                        line, buffer = buffer.split('\n', 1)
                        stripped = line.strip()
                        if stripped and not stripped.startswith('#'):
                            sample_lines.append(stripped)

                    if len(sample_lines) >= 5:
                        detected_type = detect_log_format(sample_lines)
                        status_callback(f"检测到格式: {detected_type.upper()}, 开始解析...", "blue")
                        processor = LogProcessor(log_type=detected_type)
                        for l in sample_lines:
                            processor.process_line(l)
                        sample_lines = []

                if processor:
                    while '\n' in buffer:
                        line, buffer = buffer.split('\n', 1)
                        if line.strip():
                            processor.process_line(line)

                if total_size > 0:
                    percent = min(100, int((downloaded_size / total_size) * 100))
                    progress_callback(percent)

        if processor and buffer.strip():
            for line in buffer.split('\n'):
                if line.strip():
                    processor.process_line(line)

        status_callback("下载并解析完成！", "green")
        progress_callback(100)
        callback(processor.get_result() if processor else {'error': 'No data'})

    except Exception as e:
        status_callback(f"错误: {str(e)}", "red")
        progress_callback(0)
        messagebox.showerror("错误", f"分析失败:\n{str(e)}")


def analyze_local_file(filepath, callback, progress_callback, status_callback):
    try:
        status_callback("正在检测日志格式...", "orange")
        detected_type = detect_log_format(filepath)
        status_callback(f"检测到格式: {detected_type.upper()}, 开始解析...", "blue")

        processor = LogProcessor(log_type=detected_type)

        try:
            with open(filepath, 'rb') as f:
                total_lines = sum(1 for _ in f)
        except:
            total_lines = 1

        if total_lines == 0: total_lines = 1

        current_line = 0
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                current_line += 1
                processor.process_line(line)

                if current_line % 5000 == 0:
                    percent = min(100, int((current_line / total_lines) * 100))
                    progress_callback(percent)
                    status_callback(f"解析中... {current_line}/{total_lines}", "blue")

        status_callback("解析完成！", "green")
        progress_callback(100)
        callback(processor.get_result())

    except Exception as e:
        status_callback(f"错误: {str(e)}", "red")
        messagebox.showerror("错误", str(e))


# ========================
# GUI 主程序
# ========================

class LogAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("网站日志分析工具 - V14.0")
        self.root.geometry("1200x800")

        icon_file = "图标.ico"
        if os.path.exists(icon_file):
            try:
                self.root.iconbitmap(icon_file)
            except Exception:
                pass

        self.all_raw_data = []
        self.current_page = 1
        self.total_pages = 0
        self.current_source_name = ""  # 用于存储当前分析的文件名或URL

        # --- 顶部工具栏 ---
        toolbar = ttk.Frame(root)
        toolbar.pack(fill=tk.X, padx=5, pady=5)

        self.btn_open = ttk.Button(toolbar, text="📂 打开本地文件", command=self.open_local_file)
        self.btn_open.pack(side=tk.LEFT, padx=5)

        ttk.Label(toolbar, text="URL:").pack(side=tk.LEFT, padx=(10, 0))
        self.url_entry = ttk.Entry(toolbar, width=40)
        self.url_entry.pack(side=tk.LEFT, padx=5)

        self.btn_download = ttk.Button(toolbar, text="⬇️ 下载并分析", command=self.start_url_analysis)
        self.btn_download.pack(side=tk.LEFT, padx=5)

        self.lbl_status = ttk.Label(toolbar, text="就绪", foreground="green")
        self.lbl_status.pack(side=tk.LEFT, padx=10)

        self.progress_var = tk.DoubleVar()
        self.progress = ttk.Progressbar(toolbar, variable=self.progress_var, orient='horizontal', length=300,
                                        mode='determinate')
        self.progress.pack(side=tk.RIGHT, padx=5)

        self.lbl_progress_text = ttk.Label(toolbar, text="0%", width=5)
        self.lbl_progress_text.pack(side=tk.RIGHT, padx=5)

        # --- 主内容区 ---
        main_frame = ttk.Frame(root)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        left_panel = ttk.Frame(main_frame)
        left_panel.grid(row=0, column=0, sticky="nsew", padx=5, pady=5)

        # 【新增】日志路径显示区域
        path_frame = ttk.Frame(left_panel)
        path_frame.pack(fill=tk.X, pady=(0, 5))

        ttk.Label(path_frame, text="日志路径:", font=("Arial", 9, "bold"), foreground="#333").pack(side=tk.LEFT,
                                                                                                   padx=(0, 5))

        # 使用 Entry 控件显示路径，方便用户全选复制，且设置为只读
        self.entry_log_path = ttk.Entry(path_frame, state="readonly", width=50)
        self.entry_log_path.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=5)

        # 类型检测标签
        type_frame = ttk.Frame(left_panel)
        type_frame.pack(fill=tk.X, pady=(0, 5))

        ttk.Label(type_frame, text="日志模式:", font=("Arial", 9, "bold")).pack(side=tk.LEFT, padx=(0, 5))

        self.var_log_type = tk.StringVar(value="自动检测")
        rb_auto = ttk.Radiobutton(type_frame, text="自动检测 (推荐)", variable=self.var_log_type, value="auto",
                                  state=tk.DISABLED)
        rb_auto.pack(side=tk.LEFT, padx=5)

        rb_apache = ttk.Radiobutton(type_frame, text="Nginx/Apache", variable=self.var_log_type, value="apache",
                                    state=tk.DISABLED)
        rb_apache.pack(side=tk.LEFT, padx=5)

        rb_iis = ttk.Radiobutton(type_frame, text="IIS Website", variable=self.var_log_type, value="iis",
                                 state=tk.DISABLED)
        rb_iis.pack(side=tk.LEFT, padx=5)

        self.lbl_detected_type = ttk.Label(type_frame, text="", foreground="blue", font=("Arial", 9, "italic"))
        self.lbl_detected_type.pack(side=tk.RIGHT, padx=5)

        raw_header = ttk.Frame(left_panel)
        raw_header.pack(fill=tk.X)
        ttk.Label(raw_header, text="📋 原始日志详情", font=("Arial", 10, "bold")).pack(side=tk.LEFT)

        self.btn_prev = ttk.Button(raw_header, text="< 上一页", command=self.prev_page, state=tk.DISABLED)
        self.btn_prev.pack(side=tk.LEFT, padx=5)
        self.lbl_page_info = ttk.Label(raw_header, text="第 0/0 页")
        self.lbl_page_info.pack(side=tk.LEFT, padx=5)
        self.btn_next = ttk.Button(raw_header, text="下一页 >", command=self.next_page, state=tk.DISABLED)
        self.btn_next.pack(side=tk.LEFT, padx=5)

        tree_frame = ttk.Frame(left_panel)
        tree_frame.pack(fill=tk.BOTH, expand=True)

        self.tree_raw = ttk.Treeview(tree_frame, columns=("ID", "IP", "Time", "Method", "URL", "Status", "Size"),
                                     show="headings")
        self.tree_raw.heading("ID", text="#")
        self.tree_raw.heading("IP", text="访问者IP")
        self.tree_raw.heading("Time", text="访问时间")
        self.tree_raw.heading("Method", text="方式")
        self.tree_raw.heading("URL", text="访问URL地址")
        self.tree_raw.heading("Status", text="状态")
        self.tree_raw.heading("Size", text="大小")

        self.tree_raw.column("ID", width=40)
        self.tree_raw.column("IP", width=110)
        self.tree_raw.column("Time", width=140)
        self.tree_raw.column("Method", width=50)
        self.tree_raw.column("URL", width=250)
        self.tree_raw.column("Status", width=50)
        self.tree_raw.column("Size", width=60)

        sb_raw = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree_raw.yview)
        self.tree_raw.configure(yscrollcommand=sb_raw.set)
        sb_raw.pack(side=tk.RIGHT, fill=tk.Y)
        self.tree_raw.pack(fill=tk.BOTH, expand=True)
        self.tree_raw.bind("<Button-3>", self.on_right_click_copy)

        right_panel = ttk.Frame(main_frame)
        right_panel.grid(row=0, column=1, sticky="nsew", padx=5, pady=5)

        panel_configs = [
            {"title": " URL Top", "cols": ("Key", "Count"), "heads": ("URL", "次数"), "widths": (250, 60)},
            {"title": " IP Top", "cols": ("Key", "Count"), "heads": ("IP地址", "次数"), "widths": (150, 60)},
            {"title": "🕷️ 蜘蛛类型", "cols": ("Key", "Count"), "heads": ("蜘蛛类型", "次数"), "widths": (150, 60)},
            {"title": " IP段统计 (/24)", "cols": ("Key", "Count"), "heads": ("IP段", "次数"), "widths": (150, 60)}
        ]

        self.stat_trees = []

        for i, config in enumerate(panel_configs):
            row = i // 2
            col = i % 2
            container = ttk.Frame(right_panel)
            container.grid(row=row, column=col, sticky="nsew", padx=5, pady=5)

            ttk.Label(container, text=config["title"], font=("Arial", 9, "bold")).pack(anchor="w", padx=2, pady=(0, 2))

            tree_frame_inner = ttk.Frame(container)
            tree_frame_inner.pack(fill=tk.BOTH, expand=True)

            tree = ttk.Treeview(tree_frame_inner, columns=config["cols"], show="headings", height=12,
                                selectmode='extended')
            for j, head in enumerate(config["heads"]):
                tree.heading(config["cols"][j], text=head)
                tree.column(config["cols"][j], width=config["widths"][j])

            sb = ttk.Scrollbar(tree_frame_inner, orient="vertical", command=tree.yview)
            tree.configure(yscrollcommand=sb.set)
            sb.pack(side=tk.RIGHT, fill=tk.Y)
            tree.pack(fill=tk.BOTH, expand=True)

            tree.bind("<Button-3>", self.on_right_click_copy)
            self.stat_trees.append(tree)

            btn_copy = ttk.Button(container, text=f"📋 复制选中项",
                                  command=lambda t=tree: self.copy_selected_to_clipboard(t))
            btn_copy.pack(fill=tk.X, pady=(2, 0))

        main_frame.columnconfigure(0, weight=1)
        main_frame.columnconfigure(1, weight=2)
        main_frame.rowconfigure(0, weight=1)
        right_panel.columnconfigure(0, weight=1)
        right_panel.columnconfigure(1, weight=1)
        right_panel.rowconfigure(0, weight=1)
        right_panel.rowconfigure(1, weight=1)

    def update_progress(self, percent):
        self.root.after(0, lambda: self._set_progress_ui(percent))

    def _set_progress_ui(self, percent):
        self.progress_var.set(percent)
        self.lbl_progress_text.config(text=f"{percent}%")

    def update_status(self, msg, color="black"):
        self.root.after(0, lambda: self.lbl_status.config(text=msg, foreground=color))

    def set_log_path(self, path):
        """更新日志路径显示"""
        self.entry_log_path.config(state="normal")
        self.entry_log_path.delete(0, tk.END)
        self.entry_log_path.insert(0, path)
        self.entry_log_path.config(state="readonly")
        self.current_source_name = path

    def open_local_file(self):
        filename = filedialog.askopenfilename(
            title="选择日志文件",
            filetypes=[("Text Files", "*.txt;*.log"), ("All Files", "*.*")]
        )
        if filename:
            # 【关键】在开始分析前，先更新路径显示
            self.set_log_path(filename)
            self.start_analysis_task(filename, is_url=False)

    def start_url_analysis(self):
        url = self.url_entry.get().strip()
        if not url:
            messagebox.showwarning("提示", "请输入有效的日志 URL 地址")
            return

        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
            self.url_entry.delete(0, tk.END)
            self.url_entry.insert(0, url)

        # 【关键】在开始分析前，先更新路径显示为 URL
        self.set_log_path(url)
        self.start_analysis_task(url, is_url=True)

    def start_analysis_task(self, source, is_url):
        self.progress_var.set(0)
        self.lbl_progress_text.config(text="0%")
        self.update_status("准备中...", "orange")
        self.lbl_detected_type.config(text="")

        self.btn_open.config(state=tk.DISABLED)
        self.btn_download.config(state=tk.DISABLED)
        self.url_entry.config(state=tk.DISABLED)

        self.btn_prev.config(state=tk.DISABLED)
        self.btn_next.config(state=tk.DISABLED)
        self.lbl_page_info.config(text="等待中...")

        for tree in self.stat_trees:
            for item in tree.get_children():
                tree.delete(item)
        for item in self.tree_raw.get_children():
            self.tree_raw.delete(item)

        def on_complete(result):
            self.update_ui(result)
            self.btn_open.config(state=tk.NORMAL)
            self.btn_download.config(state=tk.NORMAL)
            self.url_entry.config(state=tk.NORMAL)

        if is_url:
            thread = threading.Thread(
                target=stream_download_and_analyze,
                args=(source, on_complete, self.update_progress, self.update_status)
            )
        else:
            thread = threading.Thread(
                target=analyze_local_file,
                args=(source, on_complete, self.update_progress, self.update_status)
            )

        thread.daemon = True
        thread.start()

    def update_ui(self, result):
        if 'error' in result:
            return

        detected = result.get('detected_type', 'unknown').upper()
        self.lbl_detected_type.config(text=f"已识别: {detected}", foreground="green")

        self.update_status(f"✅ 完成！共 {result['parsed']} 条有效记录 ({detected})", "green")
        self._set_progress_ui(100)

        self.all_raw_data = result['all_records']
        self.total_pages = max(1, (len(self.all_raw_data) + PAGE_SIZE - 1) // PAGE_SIZE)
        self.current_page = 1

        if self.total_pages > 1:
            self.btn_next.config(state=tk.NORMAL)
        self.btn_prev.config(state=tk.DISABLED)

        self.refresh_stats_table(self.stat_trees[0], result['urls'])
        self.refresh_stats_table(self.stat_trees[1], result['ips'])
        self.refresh_stats_table(self.stat_trees[2], result['spiders'])
        self.refresh_stats_table(self.stat_trees[3], result['subnets'])

        self.load_raw_page(1)
        # 可选：分析完成后再次确认路径显示，防止中途被更改（虽然单线程UI不会发生）
        # self.set_log_path(self.current_source_name)

    def copy_selected_to_clipboard(self, tree_widget):
        selected_items = tree_widget.selection()
        if not selected_items:
            all_items = tree_widget.get_children()
            if not all_items:
                messagebox.showinfo("提示", "列表为空。")
                return
            items_to_copy = all_items
            is_all = True
        else:
            items_to_copy = selected_items
            is_all = False

        lines = []
        for item_id in items_to_copy:
            values = tree_widget.item(item_id, "values")
            line = "\t".join(str(v) for v in values)
            lines.append(line)

        full_text = "\n".join(lines)

        try:
            pyperclip.copy(full_text)
            count = len(items_to_copy)
            msg = f"已复制 {count} 条记录到剪贴板！"
            if is_all:
                msg += "\n(未选中特定行，已自动复制全部)"
            messagebox.showinfo("成功", msg)
        except Exception as e:
            messagebox.showerror("错误", f"复制失败: {e}")

    def on_right_click_copy(self, event):
        tree = event.widget
        item_id = tree.identify_row(event.y)
        if item_id:
            values = tree.item(item_id, "values")
            copy_text = "\t".join(str(v) for v in values)
            try:
                pyperclip.copy(copy_text)
            except Exception:
                pass

    def refresh_stats_table(self, tree_widget, data_list):
        for item in tree_widget.get_children():
            tree_widget.delete(item)
        display_limit = 2000
        for key, count in data_list[:display_limit]:
            display_key = str(key)[:40] + "..." if len(str(key)) > 40 else str(key)
            tree_widget.insert("", "end", values=(display_key, count))

    def load_raw_page(self, page_num):
        if not self.all_raw_data:
            return
        start_idx = (page_num - 1) * PAGE_SIZE
        end_idx = min(start_idx + PAGE_SIZE, len(self.all_raw_data))
        current_data = self.all_raw_data[start_idx:end_idx]

        for item in self.tree_raw.get_children():
            self.tree_raw.delete(item)

        for i, record in enumerate(current_data, start=start_idx + 1):
            self.tree_raw.insert("", "end", values=(
                i, record['ip'], record['timestamp'], record['method'],
                record['url'][:60] + "..." if len(record['url']) > 60 else record['url'],
                record['status'], record['size']
            ))

        self.lbl_page_info.config(text=f"第 {page_num}/{self.total_pages} 页")
        self.btn_prev.config(state=tk.NORMAL if page_num > 1 else tk.DISABLED)
        self.btn_next.config(state=tk.NORMAL if page_num < self.total_pages else tk.DISABLED)

    def next_page(self):
        if self.current_page < self.total_pages:
            self.current_page += 1
            self.load_raw_page(self.current_page)

    def prev_page(self):
        if self.current_page > 1:
            self.current_page -= 1
            self.load_raw_page(self.current_page)


if __name__ == "__main__":
    try:
        import pyperclip
        import requests
    except ImportError:
        import subprocess, sys

        print("正在安装依赖库...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "pyperclip", "requests"])
        import pyperclip
        import requests

    root = tk.Tk()
    app = LogAnalyzerApp(root)
    root.mainloop()


