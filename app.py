#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
邮箱批量登录与取码工具 - 本地后端服务 (v2.0 Pro)
零第三方依赖，仅使用 Python 3 标准库。

核心设计：
1. 账号级严格隔离：每个账号独立线程锁与独立连接，单账号超时/报错绝不影响其他账号，防止并发重复请求打爆同一邮箱。
2. 全兼容收信引擎：
   - 主流邮箱 IMAP 自动识别（Outlook/Hotmail/QQ/163/126/Gmail/Yahoo/iCloud/自定义IMAP）
   - Outlook / Hotmail 微软官方 OAuth2 设备码一键授权（账号密码在微软官网登一次自动持久化 refresh_token）
   - 支持 Microsoft Graph API 与 IMAP XOAUTH2
   - 收件箱 (INBOX) + 垃圾箱 (Junk/Spam) 同步拉取并按时间合并排序
3. 高精度验证码提取引擎：支持中英文、带横杠/空格验证码（如 123-456）、验证链接提取，自动过滤年份/色值/CSS干扰。
4. 原子持久化 + Windows 文件锁重试，经得起高并发暴力测试。
"""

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
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_FILE = os.path.join(BASE_DIR, "accounts_data.json")
INDEX_FILE = os.path.join(BASE_DIR, "index.html")
DEFAULT_PORT = 18923

MS_PUBLIC_CLIENT_ID = "9e5f94bc-e8a4-4e73-b8be-63364c29d753"
MS_IMAP_SCOPE = "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"

DATA_LOCK = threading.RLock()
ACCOUNT_LOCKS_GUARD = threading.Lock()
ACCOUNT_LOCKS = {}  # account_id -> threading.Lock
INBOX_CACHE_LOCK = threading.Lock()
INBOX_CACHE = {}  # account_id -> {"fetched_at": str, "messages": list}
OAUTH_FLOWS_LOCK = threading.Lock()
OAUTH_FLOWS = {}  # flow_id -> dict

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


def get_account_lock(acc_id: str) -> threading.Lock:
    with ACCOUNT_LOCKS_GUARD:
        lock = ACCOUNT_LOCKS.get(acc_id)
        if lock is None:
            lock = threading.Lock()
            ACCOUNT_LOCKS[acc_id] = lock
        return lock


def clean_email_field(val: str) -> str:
    s = str(val or "").strip()
    # 自动剥离常见中文/英文标签前缀，如 "邮箱：" "账号:" "email:"
    s = re.sub(r"^(?:邮箱|账号|帐号|用户名|email|e-mail|mail|account|user|username)\s*[:：=]\s*", "", s, flags=re.IGNORECASE).strip()
    m = re.search(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", s)
    return m.group(0) if m else s


def clean_password_field(val: str) -> str:
    s = str(val or "").strip()
    s = re.sub(r"^(?:密码|授权码|口令|password|pass|pwd|auth\s*code)\s*[:：=]\s*", "", s, flags=re.IGNORECASE).strip()
    return s


def detect_provider(email_addr: str, custom_host: str = "", custom_port: int = 993):
    email_addr = clean_email_field(email_addr)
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
        tmp_path = f"{DATA_FILE}.{threading.get_ident()}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        for attempt in range(6):
            try:
                os.replace(tmp_path, DATA_FILE)
                return
            except PermissionError:
                time.sleep(0.05 * (attempt + 1))
        # 最后兜底直接覆写
        try:
            with open(DATA_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        finally:
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except Exception:
                pass


def decode_mime_header(raw_val: str) -> str:
    if not raw_val:
        return ""
    try:
        parts = email.header.decode_header(raw_val)
    except Exception:
        return str(raw_val).strip()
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
    text = re.sub(r"(?is)<(script|style|head).*?>.*?</\1>", " ", raw_html)
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</(p|div|tr|li|h[1-6]|td)>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n", text)
    return text.strip()


def extract_verification_code(subject: str, text_body: str):
    """高精度提取中/英/日文验证码（自动过滤页脚邮编如 Redmond WA 98052、年份、色值与纯通知邮件）"""
    combined = f"{subject}\n{text_body}"
    cleaned = re.sub(r"https?://\S+", " ", combined)
    cleaned = re.sub(r"#[0-9a-fA-F]{3,8}\b", " ", cleaned)
    cleaned = re.sub(r"\b\d+(?:px|em|rem|pt|%)\b", " ", cleaned, flags=re.IGNORECASE)
    # 过滤常见美国公司页脚邮编（如 Microsoft Redmond, WA 98052 / Google CA 94043 等）
    cleaned = re.sub(r"\b(?:WA|CA|NY|TX|MA|IL|FL)\s+\d{5}(?:-\d{4})?\b", " ", cleaned)
    cleaned = re.sub(r"Redmond,?\s*WA\s*98052", " ", cleaned, flags=re.IGNORECASE)

    blacklist_words = {
        "http", "https", "html", "body", "font", "size", "color", "style",
        "width", "height", "table", "align", "center", "border", "margin",
        "padding", "email", "login", "click", "here", "this", "that", "your",
        "from", "with", "have", "will", "been", "account", "verify", "valid",
        "minutes", "minute", "seconds", "please", "below", "above", "enter",
        "never", "share", "anyone", "expire", "expires", "support", "service",
        "outlook", "google", "github", "microsoft", "openai", "discord",
    }

    def is_valid_code(cand: str, strict_dummy: bool = False) -> bool:
        c = re.sub(r"[\s\-]", "", cand)
        if not (4 <= len(c) <= 8):
            return False
        if c.lower() in blacklist_words:
            return False
        if not re.search(r"\d", c):
            return False
        if re.fullmatch(r"20[12]\d", c):
            return False
        if strict_dummy and c in ("0000", "1111", "000000"):
            return False
        return True

    # 1. 带横杠的 6~8 位验证码（如 123-456 / 1234-5678）
    kw_hyphen_patterns = [
        r"(?:验证码|校验码|动态码|安全码|安全代码|确认码|code|otp|passcode|pin|コード)\s*(?:为|是|is|：|:|-|「)?\s*[\[\(【「\"'`\*]?(\d{3}[-\s]\d{3}|\d{4}[-\s]\d{4})[\]\)】」\"'`\*]?",
    ]
    for pat in kw_hyphen_patterns:
        for m in re.finditer(pat, cleaned, re.IGNORECASE):
            raw = m.group(1).strip()
            compact = re.sub(r"[\s\-]", "", raw)
            if is_valid_code(compact):
                return compact

    # 2. 强关键词匹配（中/英/日文，支持换行后紧跟验证码）
    kw_patterns = [
        r"(?:验证码|校验码|动态码|安全码|安全代码|确认码|一次性代码|登录码|激活码|认证码|提取码|口令)\s*(?:为|是|：|:|为：|是：)?\s*[\r\n]*\s*[\[\(【「\"'`\*]?([A-Za-z0-9]{4,8})[\]\)】」\"'`\*]?",
        r"(?:確認コード|認証コード|セキュリティコード|コード)\s*[:：は]?\s*[\r\n]*\s*[「『\[\(\"'`\*]?([A-Za-z0-9]{4,8})[」』\]\)\"'`\*]?",
        r"(?:verification\s*code|security\s*code|passcode|one[- ]time\s*(?:code|password|passcode)|login\s*code|sign[- ]?in\s*code|confirmation\s*code|auth(?:entication)?\s*code|access\s*code|otp|pin\s*code|your\s*code)\s*(?:is|:|：|-)?\s*[\r\n]*\s*[\[\(\"'`\*]?([A-Za-z0-9]{4,8})[\]\)\"'`\*]?",
        r"(?:代码|Code|CODE)\s*[:：]\s*([A-Za-z0-9]{4,8})",
    ]
    for pat in kw_patterns:
        for m in re.finditer(pat, cleaned, re.IGNORECASE):
            cand = m.group(1).strip()
            if is_valid_code(cand):
                return cand

    # 排除纯安全通知邮件（如 New sign-in detected / New app connected / security info added），避免误抓页脚数字
    is_alert_only = bool(re.search(
        r"new\s+sign[- ]?in\s+detected|new\s+app\(s\)\s+connected|security\s+info\s+was\s+added|unusual\s+sign[- ]?in|新しいデバイスでログイン",
        subject or "",
        re.IGNORECASE,
    ))
    if is_alert_only:
        return ""

    # 3. 主题/正文明显与验证码相关时，提取独立数字码（优先 6 位，其次 4-8 位）
    is_verify_mail = bool(re.search(
        r"验证|校验|安全码|安全代码|动态码|一次性|確認コード|認証コード|コード|verify|verification|code|otp|passcode|two-factor|2fa",
        combined,
        re.IGNORECASE,
    ))
    if is_verify_mail:
        for length_pat in [
            r"(?<!\d)(\d{3}-\d{3})(?!\d)",
            r"(?<!\d)(\d{6})(?!\d)",
            r"(?<!\d)(\d{4,8})(?!\d)",
        ]:
            for m in re.finditer(length_pat, cleaned):
                cand = re.sub(r"-", "", m.group(1))
                if is_valid_code(cand, strict_dummy=True):
                    return cand

    return ""


def extract_verify_links(raw_text: str):
    urls = re.findall(r"https?://[^\s\"'<>()]+", raw_text or "")
    for u in urls:
        low = u.lower()
        if any(k in low for k in ("verify", "confirm", "activate", "token", "auth", "login", "magic", "code")):
            if not any(bad in low for bad in ("unsubscribe", "privacy", "terms", "help.", "support.")):
                return u.rstrip(".,;)")
    return ""


def parse_date_info(date_str: str):
    if not date_str:
        return "", 0.0
    try:
        dt = email.utils.parsedate_to_datetime(date_str)
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return dt.strftime("%Y-%m-%d %H:%M:%S"), dt.timestamp()
    except Exception:
        try:
            s = date_str.replace("Z", "+00:00")
            dt = datetime.fromisoformat(s)
            if dt.tzinfo is not None:
                dt = dt.astimezone()
            return dt.strftime("%Y-%m-%d %H:%M:%S"), dt.timestamp()
        except Exception:
            return date_str[:19], 0.0


def parse_email_message(raw_bytes: bytes, uid_str: str = "", folder_label: str = "收件箱"):
    msg = email.message_from_bytes(raw_bytes)
    subject = decode_mime_header(msg.get("Subject", "(无主题)"))
    sender = decode_mime_header(msg.get("From", ""))
    date_str, ts = parse_date_info(msg.get("Date", ""))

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
        "uid": f"{folder_label}:{uid_str}",
        "folder": folder_label,
        "subject": subject or "(无主题)",
        "from": sender,
        "date": date_str,
        "ts": ts,
        "code": code,
        "verify_link": verify_link,
        "preview": plain_text[:280].replace("\n", " "),
        "text": plain_text[:15000],
        "html": html_body[:45000],
    }


def _background_poll_device_flow(flow_id: str, interval: int = 5):
    """后台守护线程持续轮询微软授权结果，即使前端弹窗关闭去别的邮箱看验证码也能自动完成绑定！"""
    wait_sec = max(3, min(10, int(interval or 5)))
    while True:
        time.sleep(wait_sec)
        res = poll_microsoft_device_flow(flow_id)
        status = res.get("status")
        if status == "authorized":
            acc_id = res.get("account_id")
            if acc_id:
                try:
                    data = load_data()
                    target = next((a for a in data["accounts"] if a["id"] == acc_id), None)
                    if target:
                        fetch_res = fetch_account_emails_isolated(dict(target), limit=30, include_junk=True)
                        update_account_fetch_state(acc_id, fetch_res)
                except Exception:
                    pass
            return
        if status != "pending":
            return


def start_microsoft_device_flow(account_id: str, client_id: str = ""):
    cid = (client_id or MS_PUBLIC_CLIENT_ID).strip()
    payload = urllib.parse.urlencode({
        "client_id": cid,
        "scope": MS_IMAP_SCOPE,
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://login.microsoftonline.com/consumers/oauth2/v2.0/devicecode",
        data=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    flow_id = uuid.uuid4().hex[:12]
    interval = int(data.get("interval", 5))
    with OAUTH_FLOWS_LOCK:
        now = time.time()
        for k in list(OAUTH_FLOWS.keys()):
            if OAUTH_FLOWS[k]["expires_at"] < now:
                OAUTH_FLOWS.pop(k, None)
        OAUTH_FLOWS[flow_id] = {
            "account_id": account_id,
            "device_code": data["device_code"],
            "client_id": cid,
            "expires_at": now + int(data.get("expires_in", 900)),
            "result": None,
        }
    threading.Thread(
        target=_background_poll_device_flow,
        args=(flow_id, interval),
        daemon=True,
    ).start()
    return {
        "ok": True,
        "flow_id": flow_id,
        "user_code": data.get("user_code", ""),
        "verification_uri": data.get("verification_uri") or "https://www.microsoft.com/link",
        "interval": interval,
        "message": data.get("message", ""),
    }


def get_outlook_token_owner(access_token: str) -> str:
    """查询该 OAuth2 access_token 实际对应的微软邮箱地址，防止浏览器串号绑定错误"""
    try:
        req = urllib.request.Request(
            "https://outlook.office.com/api/v2.0/me",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            info = json.loads(resp.read().decode("utf-8", errors="replace"))
            return (info.get("EmailAddress") or info.get("Id") or "").strip().lower()
    except Exception:
        return ""


def fetch_via_outlook_rest_api(access_token: str, limit: int = 30, include_junk: bool = True):
    """通过 Outlook REST API v2.0 直接拉取收件箱与垃圾箱（无需开启 IMAP，速度更快）"""
    folders = [("inbox", "收件箱")]
    if include_junk:
        folders.append(("junkemail", "垃圾箱"))

    messages = []
    per_folder = max(10, min(60, limit))
    for folder_id, folder_label in folders:
        url = (
            f"https://outlook.office.com/api/v2.0/me/mailFolders/{folder_id}/messages"
            f"?$top={per_folder}&$orderby=ReceivedDateTime%20desc"
            f"&$select=Id,Subject,From,ReceivedDateTime,BodyPreview,Body"
        )
        req = urllib.request.Request(
            url,
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=18) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception:
            if folder_id == "inbox":
                raise
            continue

        for item in data.get("value", []):
            subject = item.get("Subject") or "(无主题)"
            from_obj = (item.get("From") or {}).get("EmailAddress") or {}
            sender_name = from_obj.get("Name") or ""
            sender_addr = from_obj.get("Address") or ""
            sender = f"{sender_name} <{sender_addr}>".strip() if sender_name else sender_addr
            date_str, ts = parse_date_info(item.get("ReceivedDateTime") or "")
            body_obj = item.get("Body") or {}
            content_type = (body_obj.get("ContentType") or "").lower()
            content = body_obj.get("Content") or ""
            if content_type == "html":
                html_body = content
                plain_text = strip_html(content)
            else:
                html_body = ""
                plain_text = content or (item.get("BodyPreview") or "")
            code = extract_verification_code(subject, plain_text)
            verify_link = extract_verify_links(html_body or plain_text)
            messages.append({
                "uid": item.get("Id", ""),
                "folder": folder_label,
                "subject": subject,
                "from": sender,
                "date": date_str,
                "ts": ts,
                "code": code,
                "verify_link": verify_link,
                "preview": (item.get("BodyPreview") or plain_text[:280]).replace("\n", " "),
                "text": plain_text[:15000],
                "html": html_body[:45000],
            })

    messages.sort(key=lambda m: m.get("ts", 0.0), reverse=True)
    return messages[:limit]


def poll_microsoft_device_flow(flow_id: str):
    with OAUTH_FLOWS_LOCK:
        flow = OAUTH_FLOWS.get(flow_id)
    if not flow:
        return {"ok": False, "status": "expired", "error": "授权会话不存在或已过期，请重新发起"}
    if flow.get("result") is not None:
        return flow["result"]
    if time.time() > flow["expires_at"]:
        with OAUTH_FLOWS_LOCK:
            OAUTH_FLOWS.pop(flow_id, None)
        return {"ok": False, "status": "expired", "error": "授权码已过期，请重新点击授权"}

    payload = urllib.parse.urlencode({
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        "client_id": flow["client_id"],
        "device_code": flow["device_code"],
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
        data=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
        refresh_token = body.get("refresh_token", "")
        access_token = body.get("access_token", "")
        if not refresh_token:
            return {"ok": False, "status": "error", "error": "未获取到 refresh_token"}

        # 自动核对实际授权的微软邮箱，防止浏览器已登其他账号导致串号绑定
        actual_email = get_outlook_token_owner(access_token) if access_token else ""
        bound_acc_id = flow["account_id"]
        bound_email = ""
        rebound_note = ""

        with DATA_LOCK:
            data = load_data()
            target_acc = next((a for a in data["accounts"] if a["id"] == flow["account_id"]), None)
            if actual_email:
                matched_acc = next((a for a in data["accounts"] if clean_email_field(a.get("email", "")).lower() == actual_email), None)
                if matched_acc and (not target_acc or matched_acc["id"] != target_acc["id"]):
                    target_acc = matched_acc
                    bound_acc_id = matched_acc["id"]
                    rebound_note = f"检测到浏览器登录的是 {actual_email}，已自动绑定到对应账号！"
                elif target_acc and clean_email_field(target_acc.get("email", "")).lower() != actual_email:
                    rebound_note = f"注意：浏览器实际登录的是 {actual_email}（与当前选中账号不同），已按实际登录账号绑定。"
            if target_acc:
                target_acc["client_id"] = flow["client_id"]
                target_acc["refresh_token"] = refresh_token
                target_acc["error"] = ""
                bound_email = target_acc["email"]
            save_data(data)
        final_res = {
            "ok": True,
            "status": "authorized",
            "account_id": bound_acc_id,
            "bound_email": bound_email,
            "actual_email": actual_email,
            "note": rebound_note,
        }
        with OAUTH_FLOWS_LOCK:
            if flow_id in OAUTH_FLOWS:
                OAUTH_FLOWS[flow_id]["result"] = final_res
                OAUTH_FLOWS[flow_id]["expires_at"] = time.time() + 120
        return final_res
    except urllib.error.HTTPError as e:
        try:
            err_body = json.loads(e.read().decode("utf-8", errors="replace"))
        except Exception:
            err_body = {}
        err_code = err_body.get("error", "")
        if err_code in ("authorization_pending", "slow_down"):
            return {"ok": True, "status": "pending"}
        if err_code in ("authorization_declined", "expired_token", "bad_verification_code"):
            with OAUTH_FLOWS_LOCK:
                OAUTH_FLOWS.pop(flow_id, None)
            return {"ok": False, "status": "expired", "error": err_body.get("error_description") or "授权被取消或已过期"}
        return {"ok": False, "status": "error", "error": err_body.get("error_description") or str(e)}
    except Exception as e:
        return {"ok": False, "status": "error", "error": str(e)}


def refresh_microsoft_token(client_id: str, refresh_token: str):
    endpoints = [
        "https://login.microsoftonline.com/consumers/oauth2/v2.0/token",
        "https://login.microsoftonline.com/common/oauth2/v2.0/token",
    ]
    scopes_list = [
        "https://outlook.office.com/IMAP.AccessAsUser.All offline_access",
        "https://graph.microsoft.com/Mail.Read offline_access",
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
    raise RuntimeError(f"微软 OAuth2 令牌刷新失败: {last_err[:240]}")


def fetch_via_graph_api(access_token: str, limit: int = 30, include_junk: bool = True):
    folders = [("inbox", "收件箱")]
    if include_junk:
        folders.append(("junkemail", "垃圾箱"))

    messages = []
    per_folder = max(10, min(60, limit))
    for folder_id, folder_label in folders:
        url = (
            f"https://graph.microsoft.com/v1.0/me/mailFolders/{folder_id}/messages"
            f"?$top={per_folder}&$orderby=receivedDateTime%20desc"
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
        try:
            with urllib.request.urlopen(req, timeout=18) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
        except Exception:
            if folder_id == "inbox":
                raise
            continue

        for item in data.get("value", []):
            subject = item.get("subject") or "(无主题)"
            from_obj = (item.get("from") or {}).get("emailAddress") or {}
            sender_name = from_obj.get("name") or ""
            sender_addr = from_obj.get("address") or ""
            sender = f"{sender_name} <{sender_addr}>".strip() if sender_name else sender_addr
            date_str, ts = parse_date_info(item.get("receivedDateTime") or "")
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
                "folder": folder_label,
                "subject": subject,
                "from": sender,
                "date": date_str,
                "ts": ts,
                "code": code,
                "verify_link": verify_link,
                "preview": (item.get("bodyPreview") or plain_text[:280]).replace("\n", " "),
                "text": plain_text[:15000],
                "html": html_body[:45000],
            })

    messages.sort(key=lambda m: m.get("ts", 0.0), reverse=True)
    return messages[:limit]


def find_junk_mailbox(imap):
    try:
        typ, boxes = imap.list()
        if typ != "OK" or not boxes:
            return None
        for b in boxes:
            line = b.decode("utf-8", errors="ignore") if isinstance(b, bytes) else str(b)
            m = re.search(r'"([^"]+)"\s*$', line)
            name = m.group(1) if m else line.split()[-1]
            low = line.lower()
            if "\\junk" in low or name.lower() in (
                "junk", "spam", "junk email", "[gmail]/spam", "bulk mail", "junk e-mail", "垃圾邮件"
            ):
                return name
        return None
    except Exception:
        return None


def fetch_mailbox_messages(imap, mailbox_name: str, folder_label: str, limit: int):
    try:
        quoted = f'"{mailbox_name}"' if " " in mailbox_name and not mailbox_name.startswith('"') else mailbox_name
        typ, _ = imap.select(quoted, readonly=True)
        if typ != "OK":
            return []
        typ, data = imap.search(None, "ALL")
        if typ != "OK" or not data or not data[0]:
            return []
        ids = data[0].split()
        recent_ids = ids[-limit:][::-1]
        msgs = []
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
                msgs.append(parse_email_message(raw_bytes, msg_id.decode("ascii", errors="ignore"), folder_label))
        return msgs
    except Exception:
        return []


def fetch_via_imap(email_addr: str, password: str, host: str, port: int, limit: int = 30, oauth_token: str = "", include_junk: bool = True):
    context = ssl.create_default_context()
    # 使用每连接独立 timeout，严禁修改全局 socket.setdefaulttimeout
    imap = imaplib.IMAP4_SSL(host, port, ssl_context=context, timeout=20)
    try:
        if oauth_token:
            auth_str = f"user={email_addr}\x01auth=Bearer {oauth_token}\x01\x01"
            imap.authenticate("XOAUTH2", lambda x: auth_str.encode("utf-8"))
        else:
            imap.login(email_addr, password)

        if any(d in host.lower() for d in ("163.com", "126.com", "yeah.net")):
            try:
                imaplib.Commands["ID"] = ("AUTH", "SELECTED")
                imap._simple_command(
                    "ID",
                    '("name" "MailCodeTool" "version" "2.0" "vendor" "DesktopTool")',
                )
            except Exception:
                pass

        messages = fetch_mailbox_messages(imap, "INBOX", "收件箱", limit)

        if include_junk:
            junk_box = find_junk_mailbox(imap)
            if junk_box:
                junk_msgs = fetch_mailbox_messages(imap, junk_box, "垃圾箱", min(15, limit))
                messages.extend(junk_msgs)

        messages.sort(key=lambda m: m.get("ts", 0.0), reverse=True)
        return messages[:limit]
    finally:
        try:
            imap.logout()
        except Exception:
            pass


def fetch_account_emails_isolated(account: dict, limit: int = 30, include_junk: bool = True):
    """带账号级独立锁的收信函数，防止同一账号并发重入"""
    acc_id = account.get("id", "")
    lock = get_account_lock(acc_id)
    with lock:
        return _fetch_account_emails_impl(account, limit=limit, include_junk=include_junk)


def _fetch_account_emails_impl(account: dict, limit: int = 30, include_junk: bool = True):
    email_addr = clean_email_field(account.get("email") or "")
    password = clean_password_field(account.get("password") or "")
    client_id = (account.get("client_id") or "").strip()
    refresh_token = (account.get("refresh_token") or "").strip()
    custom_host = (account.get("imap_host") or "").strip()
    custom_port = int(account.get("imap_port") or 993)

    if not email_addr:
        return {"ok": False, "error": "邮箱地址为空"}

    host, port, provider = detect_provider(email_addr, custom_host, custom_port)

    # 1. Microsoft OAuth2 (client_id + refresh_token)
    if client_id and refresh_token:
        try:
            access_token, scope = refresh_microsoft_token(client_id, refresh_token)
            # 优先使用 Outlook REST API v2.0（速度最快、无需手动开启 IMAP、且不依赖邮箱名匹配）
            try:
                msgs = fetch_via_outlook_rest_api(access_token, limit=limit, include_junk=include_junk)
                return build_fetch_result(msgs, provider, "Outlook REST")
            except Exception:
                pass
            if "graph.microsoft.com" in (scope or ""):
                try:
                    msgs = fetch_via_graph_api(access_token, limit=limit, include_junk=include_junk)
                    return build_fetch_result(msgs, provider, "OAuth2 Graph")
                except Exception:
                    pass
            msgs = fetch_via_imap(
                email_addr, "", host or "outlook.office365.com", 993,
                limit=limit, oauth_token=access_token, include_junk=include_junk
            )
            return build_fetch_result(msgs, provider, "OAuth2 IMAP")
        except Exception as e:
            return {"ok": False, "error": str(e)}

    # 2. 标准 IMAP 登录
    if not host:
        return {"ok": False, "error": "无法识别邮箱服务器，请在编辑中手动填写 IMAP 服务器地址"}
    if not password:
        return {"ok": False, "error": "未填写密码或授权码"}

    try:
        msgs = fetch_via_imap(email_addr, password, host, port, limit=limit, include_junk=include_junk)
        return build_fetch_result(msgs, provider, "IMAP")
    except imaplib.IMAP4.error as e:
        err_msg = str(e)
        low = err_msg.lower()
        if "outlook.office365.com" in host.lower():
            return {
                "ok": False,
                "need_ms_oauth": True,
                "error": (
                    "微软已停用 Outlook/Hotmail 的普通密码 IMAP 直连。"
                    "请点击「🔑 微软授权登录」用你的账号密码授权一次，之后即可永久实时收信取码！"
                ),
            }
        if "qq.com" in host.lower():
            return {
                "ok": False,
                "error": f"QQ邮箱登录失败：请确认已开启 IMAP 服务，并使用16位【授权码】而非QQ密码。（{err_msg[:100]}）",
            }
        if "163.com" in host.lower() or "126.com" in host.lower():
            return {
                "ok": False,
                "error": f"网易邮箱登录失败：请确认已开启 IMAP 服务，并使用【授权密码】。（{err_msg[:100]}）",
            }
        if "gmail.com" in host.lower():
            return {
                "ok": False,
                "error": f"Gmail 登录失败：请开启两步验证后使用 16 位【应用专用密码(App Password)】。（{err_msg[:100]}）",
            }
        if "authentication" in low or "login" in low or "invalid" in low:
            return {"ok": False, "error": f"账号或密码/授权码错误：{err_msg[:140]}"}
        return {"ok": False, "error": f"IMAP 错误：{err_msg[:160]}"}
    except (socket.timeout, TimeoutError):
        return {"ok": False, "error": f"连接 {host}:{port} 超时，请检查网络或代理设置"}
    except Exception as e:
        return {"ok": False, "error": f"连接失败：{str(e)[:160]}"}


def build_fetch_result(messages: list, provider: str, mode: str):
    code_messages = [m for m in messages if m.get("code")]
    latest_code_msg = code_messages[0] if code_messages else None
    latest_msg = messages[0] if messages else None
    return {
        "ok": True,
        "provider": provider,
        "mode": mode,
        "fetched_at": datetime.now().strftime("%H:%M:%S"),
        "latest_code": latest_code_msg["code"] if latest_code_msg else "",
        "latest_code_subject": latest_code_msg["subject"] if latest_code_msg else "",
        "latest_code_from": latest_code_msg["from"] if latest_code_msg else "",
        "latest_code_date": latest_code_msg["date"] if latest_code_msg else "",
        "latest_code_folder": latest_code_msg["folder"] if latest_code_msg else "",
        "latest_subject": latest_msg["subject"] if latest_msg else "",
        "latest_date": latest_msg["date"] if latest_msg else "",
        "count": len(messages),
        "code_count": len(code_messages),
        "messages": messages,
    }


def parse_batch_lines(raw_text: str):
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

        email_addr = clean_email_field(parts[0])
        if "@" not in email_addr:
            continue
        password = clean_password_field(parts[1]) if len(parts) >= 2 else ""
        client_id = ""
        refresh_token = ""
        remark = ""

        for item in parts[2:]:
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


def update_account_fetch_state(acc_id: str, result: dict):
    with DATA_LOCK:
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
    if result.get("ok"):
        with INBOX_CACHE_LOCK:
            INBOX_CACHE[acc_id] = {
                "fetched_at": result.get("fetched_at", ""),
                "messages": result.get("messages", []),
            }


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class MailToolHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_json(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
            pass

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0 or length > 10 * 1024 * 1024:
                return {}
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8", errors="replace"))
            return parsed if isinstance(parsed, dict) else {}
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
            self._send_json({"ok": True, "service": "mail-code-tool", "version": "2.0"})
            return

        if path == "/api/accounts":
            data = load_data()
            self._send_json({"ok": True, "accounts": data["accounts"]})
            return

        if path == "/api/messages":
            qs = urllib.parse.parse_qs(parsed.query)
            acc_id = (qs.get("id") or [""])[0]
            with INBOX_CACHE_LOCK:
                cached = INBOX_CACHE.get(acc_id)
            if cached:
                self._send_json({"ok": True, "cached": True, **cached})
            else:
                self._send_json({"ok": True, "cached": False, "fetched_at": "", "messages": []})
            return

        self.send_error(404, "Not Found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        body = self._read_json()

        if path == "/api/accounts/add":
            email_addr = clean_email_field(body.get("email") or "")
            if not email_addr or "@" not in email_addr:
                self._send_json({"ok": False, "error": "请输入有效的邮箱地址"}, 400)
                return
            try:
                port_val = int(body.get("imap_port") or 993)
            except Exception:
                port_val = 993
            _, _, provider = detect_provider(email_addr, body.get("imap_host", ""), port_val)
            acc = {
                "id": uuid.uuid4().hex[:12],
                "email": email_addr,
                "password": clean_password_field(body.get("password") or ""),
                "client_id": str(body.get("client_id") or "").strip(),
                "refresh_token": str(body.get("refresh_token") or "").strip(),
                "imap_host": str(body.get("imap_host") or "").strip(),
                "imap_port": port_val,
                "provider": provider,
                "remark": str(body.get("remark") or "").strip(),
                "latest_code": "",
                "latest_subject": "",
                "latest_from": "",
                "latest_date": "",
                "fetched_at": "",
                "status": "idle",
                "error": "",
            }
            with DATA_LOCK:
                data = load_data()
                data["accounts"].append(acc)
                save_data(data)
            self._send_json({"ok": True, "account": acc})
            return

        if path == "/api/accounts/import":
            raw_text = str(body.get("text") or "")
            items = parse_batch_lines(raw_text)
            if not items:
                self._send_json({"ok": False, "error": "未识别到有效邮箱账号，请检查格式（每行一个：邮箱----密码）"}, 400)
                return
            with DATA_LOCK:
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
                accounts_snapshot = list(data["accounts"])
            self._send_json({"ok": True, "added": added, "updated": updated, "accounts": accounts_snapshot})
            return

        if path == "/api/accounts/update":
            acc_id = body.get("id")
            with DATA_LOCK:
                data = load_data()
                for acc in data["accounts"]:
                    if acc["id"] == acc_id:
                        email_addr = clean_email_field(body.get("email") or acc["email"])
                        acc["email"] = email_addr
                        acc["password"] = clean_password_field(body.get("password", acc.get("password", "")))
                        acc["client_id"] = str(body.get("client_id", acc.get("client_id", "")) or "").strip()
                        acc["refresh_token"] = str(body.get("refresh_token", acc.get("refresh_token", "")) or "").strip()
                        acc["imap_host"] = str(body.get("imap_host", acc.get("imap_host", "")) or "").strip()
                        try:
                            acc["imap_port"] = int(body.get("imap_port") or 993)
                        except Exception:
                            acc["imap_port"] = 993
                        acc["remark"] = str(body.get("remark", acc.get("remark", "")) or "").strip()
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
            with DATA_LOCK:
                data = load_data()
                data["accounts"] = [a for a in data["accounts"] if a["id"] not in ids]
                save_data(data)
                accounts_snapshot = list(data["accounts"])
            with INBOX_CACHE_LOCK:
                for i in ids:
                    INBOX_CACHE.pop(i, None)
            self._send_json({"ok": True, "accounts": accounts_snapshot})
            return

        if path == "/api/oauth/microsoft/start":
            acc_id = body.get("id")
            if not acc_id:
                self._send_json({"ok": False, "error": "缺少账号 ID"}, 400)
                return
            try:
                res = start_microsoft_device_flow(acc_id, str(body.get("client_id") or ""))
                self._send_json(res)
            except Exception as e:
                self._send_json({"ok": False, "error": f"发起微软授权失败：{str(e)[:180]}"}, 500)
            return

        if path == "/api/oauth/microsoft/poll":
            flow_id = str(body.get("flow_id") or "")
            res = poll_microsoft_device_flow(flow_id)
            self._send_json(res)
            return

        if path == "/api/open_incognito":
            url = str(body.get("url") or "https://www.microsoft.com/link").strip()
            if not url.startswith("https://"):
                self._send_json({"ok": False, "error": "仅允许 https 链接"}, 400)
                return
            opened = False
            # 每次创建全新独立临时用户目录，彻底隔离所有 Cookie/会话（即使旧无痕窗口没关也绝不串号）
            profile_dir = tempfile.mkdtemp(prefix="mail_tool_oauth_")
            edge_paths = [
                os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), r"Microsoft\Edge\Application\msedge.exe"),
                os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), r"Microsoft\Edge\Application\msedge.exe"),
                os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Microsoft\Edge\Application\msedge.exe"),
            ]
            chrome_paths = [
                os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), r"Google\Chrome\Application\chrome.exe"),
                os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), r"Google\Chrome\Application\chrome.exe"),
                os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Google\Chrome\Application\chrome.exe"),
            ]
            for p in edge_paths:
                if p and os.path.isfile(p):
                    subprocess.Popen(
                        [
                            p,
                            f"--user-data-dir={profile_dir}",
                            "--no-first-run",
                            "--no-default-browser-check",
                            "--inprivate",
                            "--window-size=560,720",
                            url,
                        ],
                        close_fds=True,
                    )
                    opened = True
                    break
            if not opened:
                for p in chrome_paths:
                    if p and os.path.isfile(p):
                        subprocess.Popen(
                            [
                                p,
                                f"--user-data-dir={profile_dir}",
                                "--no-first-run",
                                "--no-default-browser-check",
                                "--incognito",
                                "--window-size=560,720",
                                url,
                            ],
                            close_fds=True,
                        )
                        opened = True
                        break
            if not opened:
                shutil.rmtree(profile_dir, ignore_errors=True)
            self._send_json({"ok": opened, "error": "" if opened else "未找到 Edge 或 Chrome，请手动用无痕窗口打开"})
            return

        if path == "/api/fetch":
            acc_id = body.get("id")
            try:
                limit = max(1, min(80, int(body.get("limit") or 30)))
            except Exception:
                limit = 30
            include_junk = bool(body.get("include_junk", True))
            data = load_data()
            target = next((a for a in data["accounts"] if a["id"] == acc_id), None)
            if not target:
                self._send_json({"ok": False, "error": "账号不存在"}, 404)
                return

            result = fetch_account_emails_isolated(dict(target), limit=limit, include_junk=include_junk)
            update_account_fetch_state(acc_id, result)
            self._send_json(result)
            return

        if path == "/api/fetch_batch":
            ids = body.get("ids") or []
            try:
                limit = max(1, min(50, int(body.get("limit") or 20)))
            except Exception:
                limit = 20
            include_junk = bool(body.get("include_junk", True))
            data = load_data()
            targets = [dict(a) for a in data["accounts"] if not ids or a["id"] in ids]
            results = {}

            def worker(acc):
                res = fetch_account_emails_isolated(acc, limit=limit, include_junk=include_junk)
                update_account_fetch_state(acc["id"], res)
                return acc["id"], res

            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, max(1, len(targets)))) as ex:
                for acc_id, res in ex.map(worker, targets):
                    results[acc_id] = res

            fresh_accounts = load_data()["accounts"]
            self._send_json({"ok": True, "results": results, "accounts": fresh_accounts})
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
