#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
邮箱批量取码工具 - 静默启动器
无黑框启动本地后端服务，并自动以独立应用窗口打开界面。
"""

import ctypes
import os
import subprocess
import sys
import time
import urllib.request
import webbrowser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PORT = 18923
URL = f"http://127.0.0.1:{PORT}"
HEALTH_URL = f"{URL}/api/health"


def is_server_ready() -> bool:
    try:
        with urllib.request.urlopen(HEALTH_URL, timeout=1.0) as resp:
            return resp.status == 200
    except Exception:
        return False


def find_edge() -> str:
    candidates = [
        os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), r"Microsoft\Edge\Application\msedge.exe"),
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), r"Microsoft\Edge\Application\msedge.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Microsoft\Edge\Application\msedge.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return ""


def open_app_window():
    edge = find_edge()
    if edge:
        subprocess.Popen(
            [edge, f"--app={URL}", "--window-size=1280,820"],
            cwd=BASE_DIR,
            close_fds=True,
        )
    else:
        webbrowser.open(URL)


def main():
    try:
        if not is_server_ready():
            app_py = os.path.join(BASE_DIR, "app.py")
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) | getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            subprocess.Popen(
                [sys.executable, app_py],
                cwd=BASE_DIR,
                creationflags=creationflags,
                close_fds=True,
            )
            for _ in range(30):
                if is_server_ready():
                    break
                time.sleep(0.2)

        if not is_server_ready():
            raise RuntimeError("本地服务启动超时，请检查端口 18923 是否被占用。")

        open_app_window()
    except Exception as e:
        log_path = os.path.join(BASE_DIR, "launcher_error.log")
        with open(log_path, "w", encoding="utf-8") as f:
            f.write(str(e))
        ctypes.windll.user32.MessageBoxW(
            0,
            f"启动失败：{e}\n详细日志：{log_path}",
            "邮箱批量取码工具",
            0x10,
        )


if __name__ == "__main__":
    main()
