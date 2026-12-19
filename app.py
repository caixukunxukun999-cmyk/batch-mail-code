#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
邮箱批量登录与取码工具 - 本地后端服务
零第三方依赖，仅使用 Python 3 标准库。
支持：
- 主流邮箱 IMAP 自动识别（QQ/163/126/Gmail/Yahoo/iCloud/Outlook/自定义IMAP）
- Outlook / Hotmail OAuth2（refresh_token + client_id）Graph API 与 IMAP XOAUTH2
- 网易邮箱 IMAP ID 握手兼容
- 智能中英文验证码提取 + 验证链接提取
- 并发批量取码 & 本地 JSON 持久化
"""

import base64
import concurrent.futures
import email
import email.header
import email.utils
import html
import imaplib
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, "accounts_data.json")
INDEX_FILE = os.path.join(BASE_DIR, "index.html")
DEFAULT_PORT = 18923

DATA_LOCK = threading.Lock()

# 常见邮箱 IMAP 配置表
IMAP_PRESETS = {
    "outlook.com": ("outlook.office365.com", 993, "Outlook"),
    "hotmail.com": ("outlook.office365.com", 993, "Outlook"),
    "live.com": ("outlook.office365.com", 993, "Outlook"),
    "msn.com": ("outlook.office365.com", 993, "Outlook"),
    "qq.com": ("imap.qq.com", 993, "QQ邮箱"),
    "foxmail.com": ("imap.qq.com", 993, "Foxmail"),
    "163.com": ("imap.163.com", 993, "网易163"),
    "126.com": ("imap.126.com", 993, "网易126"),
    "yeah.net": ("imap.yeah.net", 993, "Yeah邮箱"),
    "gmail.com": ("imap.gmail.com", 993, "Gmail"),
    "googlemail.com": ("imap.gmail.com", 993, "Gmail"),
    "yahoo.com": ("imap.mail.yahoo.com", 993, "Yahoo"),
    "icloud.com": ("imap.mail.me.com", 993, "iCloud"),
    "me.com": ("imap.mail.me.com", 993, "iCloud"),
    "sina.com": ("imap.sina.com", 993, "新浪邮箱"),
    "sina.cn": ("imap.sina.cn", 993, "新浪邮箱"),
    "aliyun.com": ("imap.aliyun.com", 993, "阿里邮箱"),
    "sohu.com": ("imap.sohu.com", 993, "搜狐邮箱"),
    "yandex.com": ("imap.yandex.com", 993, "Yandex"),
    "yandex.ru": ("imap.yandex.com", 993, "Yandex"),
    "gmx.com": ("imap.gmx.com", 993, "GMX"),
    "gmx.net": ("imap.gmx.net", 993, "GMX"),
    "mail.ru": ("imap.mail.ru", 993, "Mail.ru"),
    "rambler.ru": ("imap.rambler.ru", 993, "Rambler"),
    "zoho.com": ("imap.zoho.com", 993, "Zoho"),
    "fastmail.com": ("imap.fastmail.com", 993, "Fastmail"),
    "aol.com": ("imap.aol.com", 993, "AOL"),
}


def detect_provider(email_addr: str, custom_host: str = "", custom_port: int = 993):
    domain = ""
    if "@" in email_addr:
        domain = email_addr.strip().lower().split("@")[-1]
    if custom_host:
        label = IMAP_PRESETS.get(domain, ("", 993, "自定义IMAP"))[2]
        return custom_host.strip(), int(custom_port or 993), label
    if domain in IMAP_PRESETS:
        return IMAP_PRESETS[domain]
    if domain:
        return f"imap.{domain}", 993, domain
    return "", 993, "未知"


def load_data():
    with DATA_LOCK:
        if not os.path.exists(DATA_FILE):
            return {"accounts": []}
        try:
            with open(DATA_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict) and isinstance(data.get("accounts"), list):
                    return data
        except Exception:
            pass
        return {"accounts": []}


def save_data(data):
    with DATA_LOCK:
        tmp_path = DATA_FILE + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, DATA_FILE)


def decode_mime_header(raw_val: str) -> str:
    if not raw_val:
        return ""
    parts = email.header.decode_header(raw_val)
    result = []
    for chunk, charset in parts:
        if isinstance(chunk, bytes):
            enc = charset or "utf-8"
            try:
                result.append(chunk.decode(enc, errors="replace"))
            except LookupError:
                result.append(chunk.decode("utf-8", errors="replace"))
        else:
            result.append(str(chunk))
    return "".join(result).strip()


def strip_html(raw_html: str) -> str:
    if not raw_html:
        return ""
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", raw_html)
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</(p|div|tr|li|h[1-6])>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n", text)
    return text.strip()


def extract_verification_code(subject: str, text_body: str):
    """从主题和正文中智能提取验证码（优先关键词附近，其次高置信度数字码）"""
    combined = f"{subject}\n{text_body}"
    # 清理常见干扰（URL、邮箱、颜色值、CSS像素）
    cleaned = re.sub(r"https?://\S+", " ", combined)
    cleaned = re.sub(r"#[0-9a-fA-F]{3,8}\b", " ", cleaned)

    # 1. 强关键词匹配（中文/英文）
    kw_patterns = [
        r"(?:验证码|校验码|动态码|安全码|确认码|一次性代码|登录码|激活码|认证码|提取码|口令)\s*(?:为|是|：|:|为：|是：)?\s*[\[\(【「\"']?([A-Za-z0-9]{4,8})[\]\)】」\"']?",
        r"(?:verification\s*code|security\s*code|passcode|one[- ]time\s*(?:code|password|passcode)|login\s*code|sign[- ]?in\s*code|confirmation\s*code|auth(?:entication)?\s*code|access\s*code|otp|pin\s*code|code)\s*(?:is|:|：|-)?\s*[\[\(\"'`\*]?([A-Za-z0-9]{4,8})[\]\)\"'`\*]?",
        r"(?:代码|Code|CODE)\s*[:：]\s*([A-Za-z0-9]{4,8})",
    ]
    blacklist_words = {
        "http", "https", "html", "body", "font", "size", "color", "style",
        "width", "height", "table", "align", "center", "border", "margin",
        "padding", "email", "login", "click", "here", "this", "that", "your",
        "from", "with", "have", "will", "been", "account", "verify", "valid",
        "minutes", "minute", "seconds", "please", "below", "above", "enter",
        "never", "share", "anyone", "expire", "expires", "support", "service",
    }

    for pat in kw_patterns:
        for m in re.finditer(pat, cleaned, re.IGNORECASE):
            cand = m.group(1).strip()
            if cand.lower() in blacklist_words:
                continue
            # 纯字母一般不是验证码，除非全大写且6位以内，但优先包含数字
            if re.search(r"\d", cand):
                if not re.fullmatch(r"20[12]\d", cand):  # 排除年份如 2025/2026
                    return cand

    # 2. 如果主题或正文明显与验证有关，尝试提取独立 4-8 位纯数字
    is_verify_mail = bool(re.search(
        r"验证|校验|安全码|登录|注册|确认|激活|动态码|verify|verification|code|otp|passcode|security|confirm|sign.?in|log.?in|auth",
        combined,
        re.IGNORECASE,
    ))
    if is_verify_mail:
        # 优先 6 位数字，其次 4/5/7/8 位数字
        for length_pat in [r"(?<!\d)(\d{6})(?!\d)", r"(?<!\d)(\d{4,8})(?!\d)"]:
            for m in re.finditer(length_pat, cleaned):
                cand = m.group(1)
                if re.fullmatch(r"20[12]\d", cand):
                    continue
                if cand in ("0000", "1111", "1234", "000000"):
                    continue
                return cand

    return ""


def extract_verify_links(raw_text: str):
    urls = re.findall(r"https?://[^\s\"'<>()]+", raw_text or "")
    for u in urls:
        low = u.lower()
        if any(k in low for k in ("verify", "confirm", "activate", "token", "auth", "login", "magic", "code")):
            return u.rstrip(".,;)")
    return ""


def format_date_str(date_str: str) -> str:
    if not date_str:
        return ""
    try:
        dt = email.utils.parsedate_to_datetime(date_str)
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        # 尝试 ISO 格式 (Graph API)
        try:
            s = date_str.replace("Z", "+00:00")
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is not None:
                dt = dt.astimezone()
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            return date_str[:19]


def parse_email_message(raw_bytes: bytes, uid_str: str = ""):
    msg = email.message_from_bytes(raw_bytes)
    subject = decode_mime_header(msg.get("Subject", "(无主题)"))
    sender = decode_mime_header(msg.get("From", ""))
    date_str = format_date_str(msg.get("Date", ""))

    text_parts = []
    html_parts = []

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = str(part.get("Content-Disposition") or "")
            if "attachment" in disp.lower():
                continue
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            charset = part.get_content_charset() or "utf-8"
            try:
                decoded = payload.decode(charset, errors="replace")
            except LookupError:
                decoded = payload.decode("utf-8", errors="replace")
            if ctype == "text/plain":
                text_parts.append(decoded)
            elif ctype == "text/html":
                html_parts.append(decoded)
    else:
        payload = msg.get_payload(decode=True)
        if payload is not None:
            charset = msg.get_content_charset() or "utf-8"
            try:
                decoded = payload.decode(charset, errors="replace")
            except LookupError:
                decoded = payload.decode("utf-8", errors="replace")
            if msg.get_content_type() == "text/html":
                html_parts.append(decoded)
            else:
                text_parts.append(decoded)

    plain_text = "\n".join(text_parts).strip()
    html_body = "\n".join(html_parts).strip()
    if not plain_text and html_body:
        plain_text = strip_html(html_body)

    code = extract_verification_code(subject, plain_text)
    verify_link = extract_verify_links(html_body or plain_text)

    return {
        "uid": uid_str,
        "subject": subject or "(无主题)",
        "from": sender,
        "date": date_str,
        "code": code,
        "verify_link": verify_link,
        "preview": plain_text[:280].replace("\n", " "),
        "text": plain_text[:12000],
        "html": html_body[:30000],
    }


def refresh_microsoft_token(client_id: str, refresh_token: str):
    """使用 refresh_token + client_id 获取 Outlook/Microsoft access_token"""
    endpoints = [
        "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
        "https://login.microsoftonline.com/common/oauth2/v2.0/token",
    ]
    scopes_list = [
        "https://graph.microsoft.com/Mail.Read offline_access",
        "https://outlook.office.com/IMAP.AccessAsUser.All offline_access",
        "",
    ]
    last_err = ""
    for url in endpoints:
        for scope in scopes_list:
            payload = {
                "client_id": client_id,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            }
            if scope:
                payload["scope"] = scope
            data = urllib.parse.urlencode(payload).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=data,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    body = json.loads(resp.read().decode("utf-8", errors="replace"))
                    if body.get("access_token"):
                        return body["access_token"], scope
            except urllib.error.HTTPError as e:
                try:
                    err_txt = e.read().decode("utf-8", errors="replace")
                except Exception:
                    err_txt = str(e)
                last_err = err_txt
            except Exception as e:
                last_err = str(e)
    raise RuntimeError(f"微软 OAuth2 令牌刷新失败: {last_err[:260]}")


def fetch_via_graph_api(access_token: str, limit: int = 10):
    url = (
        f"https://graph.microsoft.com/v1.0/me/messages"
        f"?$top={limit}&$orderby=receivedDateTime%20desc"
        f"&$select=id,subject,from,receivedDateTime,bodyPreview,body"
    )
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
        },
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    messages = []
    for item in data.get("value", []):
        subject = item.get("subject") or "(无主题)"
        from_obj = (item.get("from") or {}).get("emailAddress") or {}
        sender_name = from_obj.get("name") or ""
        sender_addr = from_obj.get("address") or ""
        sender = f"{sender_name} <{sender_addr}>".strip() if sender_name else sender_addr
        date_str = format_date_str(item.get("receivedDateTime") or "")
        body_obj = item.get("body") or {}
        content_type = (body_obj.get("contentType") or "").lower()
        content = body_obj.get("content") or ""
        if content_type == "html":
            html_body = content
            plain_text = strip_html(content)
        else:
            html_body = ""
            plain_text = content or (item.get("bodyPreview") or "")
        code = extract_verification_code(subject, plain_text)
        verify_link = extract_verify_links(html_body or plain_text)
        messages.append({
            "uid": item.get("id", ""),
            "subject": subject,
            "from": sender,
            "date": date_str,
            "code": code,
            "verify_link": verify_link,
            "preview": (item.get("bodyPreview") or plain_text[:280]).replace("\n", " "),
            "text": plain_text[:12000],
            "html": html_body[:30000],
        })
    return messages


def fetch_via_imap(email_addr: str, password: str, host: str, port: int, limit: int = 10, oauth_token: str = ""):
    context = ssl.create_default_context()
    socket.setdefaulttimeout(18)
    imap = imaplib.IMAP4_SSL(host, port, ssl_context=context, timeout=18)
    try:
        if oauth_token:
            auth_str = f"user={email_addr}\x01auth=Bearer {oauth_token}\x01\x01"
            imap.authenticate("XOAUTH2", lambda x: auth_str.encode("utf-8"))
        else:
            imap.login(email_addr, password)

        # 网易 163/126/yeah 邮箱要求发送 IMAP ID 否则可能拒绝 SELECT INBOX
        if any(d in host.lower() for d in ("163.com", "126.com", "yeah.net")):
            try:
                imaplib.Commands["ID"] = ("AUTH", "SELECTED")
                imap._simple_command(
                    "ID",
                    '("name" "MailCodeTool" "version" "1.0" "vendor" "DesktopTool")',
                )
            except Exception:
                pass

        # 依次尝试收件箱，如果开启了垃圾箱检查可后续扩展
        typ, _ = imap.select("INBOX", readonly=True)
        if typ != "OK":
            raise RuntimeError("无法打开收件箱 (INBOX)")

        typ, data = imap.search(None, "ALL")
        if typ != "OK" or not data or not data[0]:
            return []

        ids = data[0].split()
        recent_ids = ids[-limit:][::-1]  # 最新的在前
        messages = []
        for msg_id in recent_ids:
            typ, msg_data = imap.fetch(msg_id, "(RFC822)")
            if typ != "OK" or not msg_data:
                continue
            raw_bytes = None
            for part in msg_data:
                if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], bytes):
                    raw_bytes = part[1]
                    break
            if raw_bytes:
                messages.append(parse_email_message(raw_bytes, msg_id.decode("ascii", errors="ignore")))
        return messages
    finally:
        try:
            imap.logout()
        except Exception:
            pass


def fetch_account_emails(account: dict, limit: int = 10):
    email_addr = (account.get("email") or "").strip()
    password = account.get("password") or ""
    client_id = (account.get("client_id") or "").strip()
    refresh_token = (account.get("refresh_token") or "").strip()
    custom_host = (account.get("imap_host") or "").strip()
    custom_port = int(account.get("imap_port") or 993)

    if not email_addr:
        return {"ok": False, "error": "邮箱地址为空"}

    host, port, provider = detect_provider(email_addr, custom_host, custom_port)

    # 1. 如果提供了 Microsoft OAuth2 (client_id + refresh_token)
    if client_id and refresh_token:
        try:
            access_token, scope = refresh_microsoft_token(client_id, refresh_token)
            # 先尝试 Graph API，失败再尝试 IMAP XOAUTH2
            try:
                msgs = fetch_via_graph_api(access_token, limit=limit)
                return build_fetch_result(msgs, provider, "OAuth2 Graph")
            except Exception:
                msgs = fetch_via_imap(email_addr, "", host or "outlook.office365.com", 993, limit=limit, oauth_token=access_token)
                return build_fetch_result(msgs, provider, "OAuth2 IMAP")
        except Exception as e:
            return {"ok": False, "error": str(e)}

    # 2. 标准 IMAP 登录
    if not host:
        return {"ok": False, "error": "无法识别邮箱服务器，请在编辑中手动填写 IMAP 服务器地址"}
    if not password:
        return {"ok": False, "error": "未填写密码或授权码"}

    try:
        msgs = fetch_via_imap(email_addr, password, host, port, limit=limit)
        return build_fetch_result(msgs, provider, "IMAP")
    except imaplib.IMAP4.error as e:
        err_msg = str(e)
        low = err_msg.lower()
        if "outlook.office365.com" in host.lower():
            return {
                "ok": False,
                "error": (
                    "Outlook 登录被拒：微软已停用个人 Outlook/Hotmail 的普通密码 IMAP 登录。"
                    "请点击编辑填入该账号的 client_id 和 refresh_token（OAuth2），或使用已开启现代认证的凭证。"
                    f"（原始错误：{err_msg[:120]}）"
                ),
            }
        if "qq.com" in host.lower():
            return {
                "ok": False,
                "error": f"QQ邮箱登录失败：请确认已开启 IMAP 服务，并使用16位【授权码】而非QQ密码。（{err_msg[:120]}）",
            }
        if "163.com" in host.lower() or "126.com" in host.lower():
            return {
                "ok": False,
                "error": f"网易邮箱登录失败：请确认已开启 IMAP 服务，并使用【授权密码】。（{err_msg[:120]}）",
            }
        if "gmail.com" in host.lower():
            return {
                "ok": False,
                "error": f"Gmail 登录失败：请开启两步验证后使用 16 位【应用专用密码(App Password)】。（{err_msg[:120]}）",
            }
        if "authentication" in low or "login" in low or "invalid" in low:
            return {"ok": False, "error": f"账号或密码/授权码错误：{err_msg[:160]}"}
        return {"ok": False, "error": f"IMAP 错误：{err_msg[:180]}"}
    except (socket.timeout, TimeoutError):
        return {"ok": False, "error": f"连接 {host}:{port} 超时，请检查网络或代理设置"}
    except Exception as e:
        return {"ok": False, "error": f"连接失败：{str(e)[:180]}"}


def build_fetch_result(messages: list, provider: str, mode: str):
    latest_code = ""
    latest_code_msg = None
    for m in messages:
        if m.get("code"):
            latest_code = m["code"]
            latest_code_msg = m
            break
    latest_msg = messages[0] if messages else None
    return {
        "ok": True,
        "provider": provider,
        "mode": mode,
        "fetched_at": datetime.now().strftime("%H:%M:%S"),
        "latest_code": latest_code,
        "latest_code_subject": latest_code_msg["subject"] if latest_code_msg else "",
        "latest_code_from": latest_code_msg["from"] if latest_code_msg else "",
        "latest_code_date": latest_code_msg["date"] if latest_code_msg else "",
        "latest_subject": latest_msg["subject"] if latest_msg else "",
        "latest_date": latest_msg["date"] if latest_msg else "",
        "count": len(messages),
        "messages": messages,
    }


def parse_batch_lines(raw_text: str):
    """
    智能解析批量导入文本，每行支持：
    - email----password
    - email----password----client_id----refresh_token
    - email----password----refresh_token----client_id
    - email:password / email|password / email,password / email 空格 password
    """
    uuid_re = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    parsed = []
    for raw_line in (raw_text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "----" in line:
            parts = [p.strip() for p in line.split("----")]
        elif "|" in line:
            parts = [p.strip() for p in line.split("|")]
        elif "\t" in line:
            parts = [p.strip() for p in line.split("\t")]
        elif "," in line and "@" in line.split(",")[0]:
            parts = [p.strip() for p in line.split(",")]
        elif ":" in line and "@" in line.split(":")[0]:
            parts = [p.strip() for p in line.split(":")]
        else:
            parts = line.split()

        if len(parts) < 1 or "@" not in parts[0]:
            continue

        email_addr = parts[0]
        password = parts[1] if len(parts) >= 2 else ""
        client_id = ""
        refresh_token = ""
        remark = ""

        extras = parts[2:]
        for item in extras:
            if not item:
                continue
            if uuid_re.match(item) and not client_id:
                client_id = item
            elif len(item) > 40 and not refresh_token:
                refresh_token = item
            elif not remark:
                remark = item

        _, _, provider = detect_provider(email_addr)
        parsed.append({
            "id": uuid.uuid4().hex[:12],
            "email": email_addr,
            "password": password,
            "client_id": client_id,
            "refresh_token": refresh_token,
            "imap_host": "",
            "imap_port": 993,
            "provider": provider,
            "remark": remark,
            "latest_code": "",
            "latest_subject": "",
            "latest_from": "",
            "latest_date": "",
            "fetched_at": "",
            "status": "idle",
            "error": "",
        })
    return parsed


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class MailToolHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass  # 保持控制台安静

    def _send_json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path in ("/", "/index.html"):
            if not os.path.exists(INDEX_FILE):
                self.send_error(404, "index.html not found")
                return
            with open(INDEX_FILE, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return

        if path == "/api/health":
            self._send_json({"ok": True, "service": "mail-code-tool"})
            return

        if path == "/api/accounts":
            data = load_data()
            self._send_json({"ok": True, "accounts": data["accounts"]})
            return

        self.send_error(404, "Not Found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        body = self._read_json()

        if path == "/api/accounts/add":
            email_addr = (body.get("email") or "").strip()
            if not email_addr or "@" not in email_addr:
                self._send_json({"ok": False, "error": "请输入有效的邮箱地址"}, 400)
                return
            _, _, provider = detect_provider(email_addr, body.get("imap_host", ""), body.get("imap_port", 993))
            acc = {
                "id": uuid.uuid4().hex[:12],
                "email": email_addr,
                "password": body.get("password") or "",
                "client_id": (body.get("client_id") or "").strip(),
                "refresh_token": (body.get("refresh_token") or "").strip(),
                "imap_host": (body.get("imap_host") or "").strip(),
                "imap_port": int(body.get("imap_port") or 993),
                "provider": provider,
                "remark": (body.get("remark") or "").strip(),
                "latest_code": "",
                "latest_subject": "",
                "latest_from": "",
                "latest_date": "",
                "fetched_at": "",
                "status": "idle",
                "error": "",
            }
            data = load_data()
            data["accounts"].append(acc)
            save_data(data)
            self._send_json({"ok": True, "account": acc})
            return

        if path == "/api/accounts/import":
            raw_text = body.get("text") or ""
            items = parse_batch_lines(raw_text)
            if not items:
                self._send_json({"ok": False, "error": "未识别到有效邮箱账号，请检查格式（每行一个：邮箱----密码）"}, 400)
                return
            data = load_data()
            existing_emails = {a["email"].lower(): idx for idx, a in enumerate(data["accounts"])}
            added = 0
            updated = 0
            for item in items:
                key = item["email"].lower()
                if key in existing_emails:
                    idx = existing_emails[key]
                    old = data["accounts"][idx]
                    old["password"] = item["password"] or old.get("password", "")
                    if item["client_id"]:
                        old["client_id"] = item["client_id"]
                    if item["refresh_token"]:
                        old["refresh_token"] = item["refresh_token"]
                    if item["remark"]:
                        old["remark"] = item["remark"]
                    updated += 1
                else:
                    data["accounts"].append(item)
                    existing_emails[key] = len(data["accounts"]) - 1
                    added += 1
            save_data(data)
            self._send_json({"ok": True, "added": added, "updated": updated, "accounts": data["accounts"]})
            return

        if path == "/api/accounts/update":
            acc_id = body.get("id")
            data = load_data()
            for acc in data["accounts"]:
                if acc["id"] == acc_id:
                    email_addr = (body.get("email") or acc["email"]).strip()
                    acc["email"] = email_addr
                    acc["password"] = body.get("password", acc.get("password", ""))
                    acc["client_id"] = (body.get("client_id", acc.get("client_id", "")) or "").strip()
                    acc["refresh_token"] = (body.get("refresh_token", acc.get("refresh_token", "")) or "").strip()
                    acc["imap_host"] = (body.get("imap_host", acc.get("imap_host", "")) or "").strip()
                    acc["imap_port"] = int(body.get("imap_port") or 993)
                    acc["remark"] = (body.get("remark", acc.get("remark", "")) or "").strip()
                    _, _, provider = detect_provider(email_addr, acc["imap_host"], acc["imap_port"])
                    acc["provider"] = provider
                    save_data(data)
                    self._send_json({"ok": True, "account": acc})
                    return
            self._send_json({"ok": False, "error": "账号不存在"}, 404)
            return

        if path == "/api/accounts/delete":
            ids = set(body.get("ids") or [])
            if body.get("id"):
                ids.add(body["id"])
            data = load_data()
            data["accounts"] = [a for a in data["accounts"] if a["id"] not in ids]
            save_data(data)
            self._send_json({"ok": True, "accounts": data["accounts"]})
            return

        if path == "/api/fetch":
            acc_id = body.get("id")
            limit = int(body.get("limit") or 12)
            data = load_data()
            target = next((a for a in data["accounts"] if a["id"] == acc_id), None)
            if not target:
                self._send_json({"ok": False, "error": "账号不存在"}, 404)
                return

            result = fetch_account_emails(target, limit=limit)
            # 更新持久化状态
            data = load_data()
            for acc in data["accounts"]:
                if acc["id"] == acc_id:
                    if result.get("ok"):
                        acc["status"] = "ok"
                        acc["error"] = ""
                        acc["fetched_at"] = result.get("fetched_at", "")
                        acc["latest_code"] = result.get("latest_code", "")
                        acc["latest_subject"] = result.get("latest_code_subject") or result.get("latest_subject", "")
                        acc["latest_from"] = result.get("latest_code_from", "")
                        acc["latest_date"] = result.get("latest_code_date") or result.get("latest_date", "")
                    else:
                        acc["status"] = "error"
                        acc["error"] = result.get("error", "获取失败")
                        acc["fetched_at"] = datetime.now().strftime("%H:%M:%S")
                    break
            save_data(data)
            self._send_json(result)
            return

        if path == "/api/fetch_batch":
            ids = body.get("ids") or []
            limit = int(body.get("limit") or 8)
            data = load_data()
            targets = [a for a in data["accounts"] if not ids or a["id"] in ids]
            results = {}

            def worker(acc):
                return acc["id"], fetch_account_emails(acc, limit=limit)

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, max(1, len(targets)))) as ex:
                for acc_id, res in ex.map(worker, targets):
                    results[acc_id] = res

            data = load_data()
            for acc in data["accounts"]:
                if acc["id"] in results:
                    res = results[acc["id"]]
                    if res.get("ok"):
                        acc["status"] = "ok"
                        acc["error"] = ""
                        acc["fetched_at"] = res.get("fetched_at", "")
                        acc["latest_code"] = res.get("latest_code", "")
                        acc["latest_subject"] = res.get("latest_code_subject") or res.get("latest_subject", "")
                        acc["latest_from"] = res.get("latest_code_from", "")
                        acc["latest_date"] = res.get("latest_code_date") or res.get("latest_date", "")
                    else:
                        acc["status"] = "error"
                        acc["error"] = res.get("error", "获取失败")
                        acc["fetched_at"] = datetime.now().strftime("%H:%M:%S")
            save_data(data)
            self._send_json({"ok": True, "results": results, "accounts": data["accounts"]})
            return

        self.send_error(404, "Not Found")


def is_port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) == 0


def main():
    port = int(os.environ.get("MAIL_TOOL_PORT", DEFAULT_PORT))
    if is_port_in_use(port):
        print(f"服务已在 http://127.0.0.1:{port} 运行中")
        return
    server = ThreadingHTTPServer(("127.0.0.1", port), MailToolHandler)
    print(f"邮箱批量取码工具已启动: http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
