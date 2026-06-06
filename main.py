import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import ipaddress
import os
import webbrowser


class IPBlockGeneratorFinal:
    def __init__(self, root):
        self.root = root
        self.root.title("Web服务器 IP/网段 封禁配置生成器V3版")
        self.root.geometry("900x700")

        # === 在这里设置图标 (也可以放在 __main__ 中) ===
        # 尝试加载同目录下的 icon.ico
        icon_path = os.path.join(os.path.dirname(__file__), 'icon.ico')
        if os.path.exists(icon_path):
            try:
                self.root.iconbitmap(icon_path)
            except tk.TclError:
                pass  # 如果加载失败，忽略，使用默认图标

        # 样式设置
        self.style = ttk.Style()
        self.style.configure("TButton", padding=6)
        self.style.configure("TLabel", padding=2)

        # === 界面布局 ===

        # 1. 顶部：输入区域
        input_frame = ttk.LabelFrame(root, text="步骤 1: 输入 IP 或网段 (每行一个)", padding=10)
        input_frame.pack(fill="x", padx=10, pady=5)

        self.ip_input = scrolledtext.ScrolledText(input_frame, height=8, width=80)
        self.ip_input.pack(fill="x", padx=5, pady=5)
        self.ip_input.insert(tk.END, "221.229.173.61\n119.8.59.0/24\n116.76.38.84\n154.8.139.0/24")

        hint_label = ttk.Label(input_frame, text="提示: IIS将生成无前缀/后缀的简单匹配模式 (如 1.2.3.)。",
                               foreground="gray")
        hint_label.pack(anchor="w", padx=5)

        # 2. 中部：选项与操作
        control_frame = ttk.Frame(root, padding=10)
        control_frame.pack(fill="x", padx=10, pady=5)

        ttk.Label(control_frame, text="选择服务器类型:").pack(side="left", padx=(0, 10))

        self.server_type = tk.StringVar(value="iis")
        radio_frame = ttk.Frame(control_frame)
        radio_frame.pack(side="left", fill="x", expand=True)

        ttk.Radiobutton(radio_frame, text="Nginx", variable=self.server_type, value="nginx").pack(side="left", padx=10)
        ttk.Radiobutton(radio_frame, text="Apache(共享)", variable=self.server_type, value="apacheSh").pack(side="left", padx=10)
        ttk.Radiobutton(radio_frame, text="IIS", variable=self.server_type, value="iis").pack(side="left",padx=10)
        ttk.Radiobutton(radio_frame, text="Apache(独享)", variable=self.server_type, value="apacheEx").pack(side="left",padx=10)

        btn_generate = ttk.Button(control_frame, text="🚀 生成配置", command=self.generate_config, style="TButton")
        btn_generate.pack(side="right", padx=10)

        # 3. 底部：输出区域
        output_frame = ttk.LabelFrame(root, text="步骤 2: 生成的配置代码", padding=10)
        output_frame.pack(fill="both", expand=True, padx=10, pady=5)

        self.output_text = scrolledtext.ScrolledText(output_frame, height=20, width=80, font=("Consolas", 10))
        self.output_text.pack(fill="both", expand=True, padx=5, pady=5)

        # 复制按钮
        btn_copy = ttk.Button(output_frame, text="📋 复制到剪贴板", command=self.copy_to_clipboard)
        btn_copy.pack(anchor="e", padx=5, pady=5)

        # === 新增：跳转按钮 ===
        ttk.Button(output_frame, text="🔗 跳转外部链接").pack(side="left", padx=5,pady=5)

    def parse_inputs(self, raw_text):
        lines = raw_text.strip().split('\n')
        single_ips = set()
        networks = set()

        for line in lines:
            line = line.strip()
            if not line or line.startswith('#'):
                continue

            try:
                obj = ipaddress.ip_network(line, strict=False)

                if obj.prefixlen == 32 or obj.prefixlen == 128:
                    single_ips.add(str(obj.network_address))
                else:
                    networks.add(str(obj))

            except ValueError:
                continue

        return sorted(list(single_ips)), sorted(list(networks))

    def generate_nginx(self, single_ips, networks):
        if not single_ips and not networks:
            return "# 未检测到有效 IP 或网段"

        config_lines = ["location / {"]
        for ip in single_ips:
            config_lines.append(f"    deny {ip};")
        for net in networks:
            config_lines.append(f"    deny {net};")
        config_lines.append("}")
        return "\n".join(config_lines)

    def generate_apacheSh(self, single_ips, networks):
        if not single_ips and not networks:
            return "# 未检测到有效 IP 或网段"

        config_lines = []

        if single_ips:
            escaped_ips = [ip.replace('.', r'\.') for ip in single_ips]
            ip_pattern = "|".join(escaped_ips)
            config_lines.append(f'SetEnvIf X-Real-IP ^({ip_pattern})$ ip_deny')

        for net_str in networks:
            net_obj = ipaddress.ip_network(net_str, strict=False)
            prefix_len = net_obj.prefixlen
            ip_parts = str(net_obj.network_address).split('.')

            if prefix_len == 24:
                pattern = f"^{ip_parts[0]}\\.{ip_parts[1]}\\.{ip_parts[2]}\\.[0-9]{{1,3}}$"
            elif prefix_len == 16:
                pattern = f"^{ip_parts[0]}\\.{ip_parts[1]}\\.[0-9]{{1,3}}\\.[0-9]{{1,3}}$"
            elif prefix_len == 8:
                pattern = f"^{ip_parts[0]}\\.[0-9]{{1,3}}\\.[0-9]{{1,3}}\\.[0-9]{{1,3}}$"
            else:
                pattern = f"^{ip_parts[0]}\\.{ip_parts[1]}\\.{ip_parts[2]}\\.[0-9]{{1,3}}$"

            config_lines.append(f'SetEnvIf X-Real-IP {pattern} ip_deny')

        config_lines.append('Deny from env=ip_deny')

        return "\n".join(config_lines)

    def generate_iis(self, single_ips, networks):
        if not single_ips and not networks:
            return "<!-- 未检测到有效 IP 或网段 -->"

        conditions = []

        for ip in single_ips:
            conditions.append(f'                        <add input="{{REMOTE_ADDR}}" pattern="{ip}" />')

        for net_str in networks:
            net_obj = ipaddress.ip_network(net_str, strict=False)
            prefix_len = net_obj.prefixlen
            ip_parts = str(net_obj.network_address).split('.')
            if prefix_len == 24:
                pattern = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}."
            elif prefix_len == 16:
                pattern = f"{ip_parts[0]}.{ip_parts[1]}."
            elif prefix_len == 8:
                pattern = f"{ip_parts[0]}."
            else:
                pattern = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}."
            conditions.append(f'                        <add input="{{REMOTE_ADDR}}" pattern="{pattern}" />')

        rules_xml = "\n".join(conditions)

        xml_template = f'''<?xml version="1.0" encoding="UTF-8"?>
<configuration>
    <system.webServer>
        <rewrite>
            <rules>
                <rule name="Block_IPs_And_Nets" stopProcessing="true">
                    <match url="(.*)" />
                    <conditions logicalGrouping="MatchAny">
{rules_xml}
                    </conditions>
                    <action type="AbortRequest" />
                </rule>
            </rules>
        </rewrite>
    </system.webServer>
</configuration>'''
        return xml_template

    def generate_apacheEx(self, single_ips, networks):
        if not single_ips and not networks:
            return "# 未检测到有效 IP 或网段"
        config_lines = ["Order Allow,Deny"]
        config_lines.append("Allow from all")
        for ip in single_ips:
            config_lines.append(f"Deny from {ip};")
        for net in networks:
            config_lines.append(f"Deny from {net};")

        return "\n".join(config_lines)


    def generate_config(self):
        raw_text = self.ip_input.get("1.0", tk.END)
        single_ips, networks = self.parse_inputs(raw_text)

        if not single_ips and not networks:
            messagebox.showwarning("警告", "未检测到有效的 IP 地址或网段！")
            self.output_text.delete("1.0", tk.END)
            return

        server_type = self.server_type.get()
        config = ""

        if server_type == "nginx":
            config = self.generate_nginx(single_ips, networks)
        elif server_type == "apacheSh":
            config = self.generate_apacheSh(single_ips, networks)
        elif server_type == "iis":
            config = self.generate_iis(single_ips, networks)
        elif server_type == "apacheEx":
            config = self.generate_apacheEx(single_ips, networks)

        self.output_text.delete("1.0", tk.END)
        self.output_text.insert(tk.END, config)

    def copy_to_clipboard(self):
        content = self.output_text.get("1.0", tk.END).strip()
        if content:
            self.root.clipboard_clear()
            self.root.clipboard_append(content)
            messagebox.showinfo("成功", "配置已复制到剪贴板！")
        else:
            messagebox.showwarning("警告", "没有可复制的内容。")


if __name__ == "__main__":
    root = tk.Tk()

    # === 设置窗口图标 ===
    # 请确保当前目录下有一个名为 icon.ico 的文件
    # 如果没有，可以注释掉下面这行，或者创建一个简单的ico文件
    try:
        # 方法1: 相对路径 (推荐)
        root.iconbitmap('ip_icon.ico')

        # 方法2: 如果你没有ico文件，想用一个在线的base64图标测试，可以用以下代码替换上面那行：
        # import base64, tempfile, os
        # 这是一个简单的空白图标示例，实际使用请替换为你的ico文件
        # icon_data = "AAABAAEAAAAAAQAI..." (太长了，省略，建议直接用文件)

    except tk.TclError:
        # 如果找不到 icon.ico，程序不会崩溃，只是使用默认图标
        print("未找到 icon.ico，使用默认图标。")

    app = IPBlockGeneratorFinal(root)
    root.mainloop()
