#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Pella.app Server Controller - GitHub Actions version
يقرأ كوكيز مشفرة Base64 من متغيرات البيئة COOKIES_1 .. COOKIES_20
"""

import os
import re
import sys
import json
import time
import base64
import glob
import tempfile
import shutil
import requests
from typing import List, Dict, Optional
from http.cookiejar import MozillaCookieJar

# ========== إعدادات ==========
BASE_URL        = "https://www.pella.app"
API_URL         = "https://api.pella.app"
CLERK_BASE      = "https://clerk.pella.app"
CLERK_API_VER   = "2025-11-10"
CLERK_JS_VER    = "5.125.13"

POLL_INTERVAL   = 4
WAIT_MAX        = 120
STOP_WAIT       = 30
REQUEST_TIMEOUT = 30
MAX_RETRIES     = 3
RETRY_DELAY     = 2

# ========== طباعة ==========
def print_info(msg):    print(f"[ℹ️ ] {msg}")
def print_ok(msg):      print(f"[✅] {msg}")
def print_error(msg):   print(f"[❌] {msg}")
def print_warning(msg): print(f"[⚠️ ] {msg}")
def print_sep():        print(f"\n{'='*55}")

# ========== تحميل كوكيز من ملف (Netscape أو JSON) ==========
def load_cookies_from_file(filepath: str) -> Dict[str, str]:
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            raw = f.read()
        cleaned = re.sub(r'\[([^\]]+)\]\([^)]+\)', r'\1', raw)
        if cleaned != raw:
            filepath_clean = filepath + ".clean"
            with open(filepath_clean, 'w', encoding='utf-8') as f:
                f.write(cleaned)
            filepath = filepath_clean
    except Exception:
        pass

    cookies: Dict[str, str] = {}
    cj = MozillaCookieJar()
    try:
        cj.load(filepath, ignore_expires=True, ignore_discard=True)
        for c in cj:
            cookies[c.name] = c.value
        if cookies:
            return cookies
    except Exception:
        pass

    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if isinstance(data, dict):
            cookies = data
        elif isinstance(data, list):
            for item in data:
                if isinstance(item, dict) and 'name' in item and 'value' in item:
                    cookies[item['name']] = item['value']
        return cookies
    except Exception:
        return {}

# ========== فك Base64 وحفظ مؤقت ==========
def decode_base64_cookie(encoded: str, output_path: str) -> bool:
    """فك Base64 وحفظ الملف الناتج في output_path"""
    try:
        decoded_bytes = base64.b64decode(encoded)
        with open(output_path, 'wb') as f:
            f.write(decoded_bytes)
        return True
    except Exception as e:
        print_error(f"فشل فك Base64: {e}")
        return False

# ========== Clerk Token Manager ==========
class ClerkTokenManager:
    def __init__(self, session_id: str, session: requests.Session):
        self.session_id  = session_id
        self.session     = session
        self._token      = None
        self._expires_at = 0

    def get_token(self) -> Optional[str]:
        if self._token and time.time() < self._expires_at - 30:
            return self._token
        return self._refresh()

    def _refresh(self) -> Optional[str]:
        endpoints = [
            ("POST", f"{CLERK_BASE}/v1/client/sessions/{self.session_id}/tokens"
                     f"?__clerk_api_version={CLERK_API_VER}&_clerk_js_version={CLERK_JS_VER}"),
            ("POST", f"{CLERK_BASE}/v1/client/sessions/{self.session_id}/touch"
                     f"?__clerk_api_version={CLERK_API_VER}&_clerk_js_version={CLERK_JS_VER}"),
        ]
        for method, url in endpoints:
            try:
                resp = self.session.request(method, url, timeout=REQUEST_TIMEOUT)
                if resp.status_code == 200:
                    data = resp.json()
                    token = (data.get("jwt") or data.get("token") or
                             self._extract_token_from_response(data))
                    if token and isinstance(token, str) and '.' in token:
                        self._set_token(token)
                        return self._token
            except Exception as e:
                print_warning(f"خطأ في تجديد token: {e}")
        print_warning(f"فشل تجديد token للجلسة {self.session_id}")
        return self._token

    def _extract_token_from_response(self, data: dict) -> Optional[str]:
        if isinstance(data, dict):
            for key in ['jwt', 'token', 'access_token', 'session_token']:
                val = data.get(key)
                if val and isinstance(val, str) and '.' in val:
                    return val
            for val in data.values():
                result = self._extract_token_from_response(val)
                if result:
                    return result
        return None

    def _set_token(self, token: str):
        self._token = token
        try:
            payload = token.split('.')[1]
            payload += '=' * (4 - len(payload) % 4)
            decoded = json.loads(base64.b64decode(payload))
            self._expires_at = decoded.get('exp', time.time() + 55)
            remaining = int(self._expires_at - time.time())
            print_ok(f"تم تجديد Clerk token (صالح {remaining}s)")
        except Exception:
            self._expires_at = time.time() + 55

# ========== إنشاء الجلسة ==========
WWW_COOKIES = {"__session", "__session_cZQ0p10T", "clerk_active_context"}

def create_session(cookies_dict: Dict[str, str]) -> requests.Session:
    sess = requests.Session()
    for name, value in cookies_dict.items():
        domain = "www.pella.app" if name in WWW_COOKIES else ".pella.app"
        sess.cookies.set(name, value, domain=domain, path="/")
    sess.headers.update({
        "User-Agent":   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/124.0.0.0 Safari/537.36",
        "Content-Type": "application/json",
        "Origin":       BASE_URL,
        "Referer":      BASE_URL + "/",
    })
    return sess

def extract_session_id(cookies_dict: Dict[str, str]) -> Optional[str]:
    ctx = cookies_dict.get("clerk_active_context", "")
    match = re.search(r'(sess_[A-Za-z0-9]+)', ctx)
    if match:
        return match.group(1)
    token = cookies_dict.get("__session", "")
    if token:
        try:
            payload = token.split('.')[1]
            payload += '=' * (4 - len(payload) % 4)
            decoded = json.loads(base64.b64decode(payload))
            return decoded.get('sid')
        except Exception:
            pass
    return None

# ========== API Calls مع إعادة المحاولة ==========
def api_get_with_retry(token_mgr: ClerkTokenManager, path: str, params: dict = None) -> Optional[requests.Response]:
    for attempt in range(1, MAX_RETRIES + 1):
        token = token_mgr.get_token()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            resp = token_mgr.session.get(f"{API_URL}{path}", headers=headers, params=params, timeout=REQUEST_TIMEOUT)
            return resp
        except requests.exceptions.Timeout:
            print_warning(f"GET {path} - مهلة - محاولة {attempt}/{MAX_RETRIES}")
            if attempt < MAX_RETRIES:
                time.sleep(RETRY_DELAY)
        except Exception as e:
            print_warning(f"GET {path} فشل: {e}")
            if attempt < MAX_RETRIES:
                time.sleep(RETRY_DELAY)
    return None

def api_post_with_retry(token_mgr: ClerkTokenManager, path: str, body: dict) -> Optional[requests.Response]:
    for attempt in range(1, MAX_RETRIES + 1):
        token = token_mgr.get_token()
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        try:
            resp = token_mgr.session.post(f"{API_URL}{path}", headers=headers, json=body, timeout=REQUEST_TIMEOUT)
            return resp
        except requests.exceptions.Timeout:
            print_warning(f"POST {path} - مهلة - محاولة {attempt}/{MAX_RETRIES}")
            if attempt < MAX_RETRIES:
                time.sleep(RETRY_DELAY)
        except Exception as e:
            print_warning(f"POST {path} فشل: {e}")
            if attempt < MAX_RETRIES:
                time.sleep(RETRY_DELAY)
    return None

# ========== منطق السيرفر ==========
def get_servers(token_mgr: ClerkTokenManager) -> List[str]:
    resp = api_get_with_retry(token_mgr, "/user/servers")
    if resp is None:
        return []
    if resp.status_code == 401:
        print_error("401 Unauthorized")
        return []
    if resp.status_code != 200:
        print_error(f"HTTP {resp.status_code}: {resp.text[:150]}")
        return []
    try:
        data = resp.json()
    except Exception:
        return []
    ids = []
    items = data if isinstance(data, list) else data.get('servers') or data.get('data') or []
    for item in items:
        if isinstance(item, dict):
            sid = item.get('id') or item.get('uuid') or item.get('server_id')
            if sid:
                ids.append(str(sid))
    return ids

def stop_server(token_mgr: ClerkTokenManager, server_id: str) -> bool:
    print_info(f"إرسال STOP للسيرفر {server_id}...")
    resp = api_post_with_retry(token_mgr, "/server/stop", {"id": server_id})
    if resp and resp.status_code in [200, 201, 202, 204]:
        print_ok(f"STOP أُرسل بنجاح (HTTP {resp.status_code})")
        return True
    if resp:
        print_error(f"STOP فشل: HTTP {resp.status_code}")
    return False

def restart_server(token_mgr: ClerkTokenManager, server_id: str) -> bool:
    print_info(f"إرسال START/RESTART للسيرفر {server_id}...")
    for endpoint in ["/server/restart", "/server/start"]:
        resp = api_post_with_retry(token_mgr, endpoint, {"id": server_id})
        if resp and resp.status_code in [200, 201, 202, 204]:
            print_ok(f"تم بنجاح عبر {endpoint} (HTTP {resp.status_code})")
            return True
    return False

def get_server_status(token_mgr: ClerkTokenManager, server_id: str) -> str:
    resp = api_get_with_retry(token_mgr, "/server/info", {"id": server_id})
    if resp and resp.status_code == 200:
        try:
            data = resp.json()
            status = (data.get('status') or data.get('state') or data.get('server', {}).get('status') or '').lower()
            return status
        except Exception:
            pass
    return "unknown"

def wait_for_status(token_mgr: ClerkTokenManager, server_id: str, target: List[str], label: str, max_wait: int) -> bool:
    start = time.time()
    print_info(f"⏳ انتظار {label} (أقصى {max_wait}s)...")
    while time.time() - start < max_wait:
        status = get_server_status(token_mgr, server_id)
        print_info(f"   الحالة: {status or 'غير معروف'}")
        if any(t in status for t in target):
            print_ok(f"{label} اكتمل ✓")
            return True
        time.sleep(POLL_INTERVAL)
    print_warning(f"انتهى الوقت بدون تأكيد {label}")
    return False

def process_server(token_mgr: ClerkTokenManager, server_id: str) -> bool:
    print_sep()
    print_info(f"🖥️  معالجة السيرفر: {server_id}")

    print_info("الخطوة 1/2: إيقاف السيرفر...")
    if stop_server(token_mgr, server_id):
        wait_for_status(token_mgr, server_id, ["stopped","offline","off","inactive","exited"], "إيقاف السيرفر", STOP_WAIT)
    else:
        print_warning("تعذّر STOP، سنحاول RESTART مباشرةً")

    time.sleep(2)

    print_info("الخطوة 2/2: إعادة التشغيل...")
    if not restart_server(token_mgr, server_id):
        print_error(f"فشل RESTART للسيرفر {server_id}")
        return False

    time.sleep(5)
    confirmed = wait_for_status(token_mgr, server_id, ["running","online","active","started","restarted"], "إعادة التشغيل", WAIT_MAX)
    if confirmed:
        print_ok(f"🎉 السيرفر {server_id} يعمل بنجاح")
    else:
        print_warning(f"لم يتأكد اكتمال restart لـ {server_id}")
    return confirmed

def process_account(cookies_dict: Dict[str, str], account_name: str) -> None:
    session_id = extract_session_id(cookies_dict)
    if not session_id:
        print_error(f"{account_name}: لم يتم العثور على session ID")
        return

    print_sep()
    print_ok(f"🔄 بدء معالجة الحساب: {account_name} (Session: {session_id})")

    session = create_session(cookies_dict)
    tok_mgr = ClerkTokenManager(session_id, session)

    token = tok_mgr.get_token()
    if not token:
        token = cookies_dict.get("__session", "")
        if token:
            tok_mgr._set_token(token)
            print_warning(f"{account_name}: استخدام __session كـ fallback")
        else:
            print_error(f"{account_name}: لا يوجد token صالح - تخطي")
            return

    print_info(f"{account_name}: 🔑 اختبار الـ token...")
    test = api_get_with_retry(tok_mgr, "/user/info")
    if test and test.status_code == 200:
        print_ok(f"{account_name}: الـ token يعمل")
    elif test and test.status_code == 401:
        print_error(f"{account_name}: الـ token منتهي - تخطي")
        return
    else:
        print_warning(f"{account_name}: استجابة غير متوقعة - سنحاول المتابعة")

    print_info(f"{account_name}: 🔍 جلب قائمة السيرفرات...")
    server_ids = get_servers(tok_mgr)
    if not server_ids:
        print_warning(f"{account_name}: لا توجد سيرفرات أو فشل الجلب")
        return

    print_ok(f"{account_name}: تم العثور على {len(server_ids)} سيرفر: {server_ids}")

    results = {}
    for sid in server_ids:
        results[sid] = process_server(tok_mgr, sid)

    print_sep()
    print_info(f"📊 ملخص {account_name}:")
    for sid, ok in results.items():
        print(f"   {'✅' if ok else '❌'} {sid}")
    print_ok(f"تم: {sum(results.values())}/{len(results)} بنجاح")

# ========== الرئيسية ==========
def main():
    print_info("🌟 Pella.app Controller - GitHub Actions (Base64 secrets)")

    # إنشاء مجلد مؤقت للكوكيز
    temp_dir = tempfile.mkdtemp(prefix="pella_cookies_")
    print_info(f"تم إنشاء مجلد مؤقت: {temp_dir}")

    cookie_files = []
    # قراءة من COOKIES_1 .. COOKIES_20
    for i in range(1, 21):
        env_name = f"COOKIES_{i}"
        encoded = os.environ.get(env_name)
        if not encoded:
            continue
        # فك Base64 وحفظه كملف cookies{i}.txt
        target_file = os.path.join(temp_dir, f"cookies{i}.txt")
        if decode_base64_cookie(encoded, target_file):
            cookie_files.append(target_file)
            print_ok(f"تم تحميل وفك {env_name} -> {target_file}")
        else:
            print_error(f"فشل فك {env_name} (تنسيق Base64 غير صحيح)")

    if not cookie_files:
        print_error("لم يتم العثور على أي كوكيز صالحة في المتغيرات COOKIES_1..COOKIES_20")
        shutil.rmtree(temp_dir, ignore_errors=True)
        sys.exit(1)

    print_ok(f"تم تجهيز {len(cookie_files)} ملف كوكيز")

    # معالجة كل ملف كوكيز
    for idx, filepath in enumerate(cookie_files, start=1):
        cookies_dict = load_cookies_from_file(filepath)
        if not cookies_dict:
            print_warning(f"الملف {filepath} لا يحتوي على كوكيز صالحة - تخطي")
            continue
        account_name = f"account_{idx}"
        process_account(cookies_dict, account_name)
        print_sep()
        print_info(f"انتهى حساب {account_name}\n")

    # تنظيف المجلد المؤقت
    shutil.rmtree(temp_dir, ignore_errors=True)
    print_info("✨ انتهى تنفيذ جميع الحسابات")

if __name__ == "__main__":
    main()