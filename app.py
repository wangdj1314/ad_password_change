#!/usr/bin/env python3
"""
AD Password Reset Service - Standalone LDAP Backend
Pure LDAP operations, no IIS/ASP.NET dependency.
"""

import os
import re
import time
import ssl
import logging
from collections import defaultdict
from threading import Lock

import yaml
from flask import Flask, request, jsonify, send_from_directory, render_template
from ldap3 import Server, Connection, ALL, NTLM, SUBTREE
from ldap3.core.exceptions import (
    LDAPSocketOpenError, LDAPBindError, LDAPException
)
from ldap3.core.tls import Tls

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s'
)
log = logging.getLogger('pwd-reset')

# ---------------------------------------------------------------------------
# Load Configuration
# ---------------------------------------------------------------------------
CONFIG_PATH = os.environ.get('CONFIG_PATH', 'config.yaml')

def load_config():
    with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
        return yaml.safe_load(f)

config = load_config()
LDAP_CFG = config['ldap']
SEC_CFG = config.get('security', {})
UI_CFG = config.get('ui', {})

# ---------------------------------------------------------------------------
# Flask App
# ---------------------------------------------------------------------------
app = Flask(__name__, static_folder='static', static_url_path='', template_folder='templates')
app.secret_key = SEC_CFG.get('secret_key', 'change-me')

# ---------------------------------------------------------------------------
# Rate Limiter - Sliding Window with Failure Lockout
# ---------------------------------------------------------------------------
class RateLimiter:
    """Thread-safe sliding-window rate limiter with consecutive-failure lockout."""

    def __init__(self):
        self._lock = Lock()
        self._timestamps = defaultdict(list)   # key -> [timestamp, ...]
        self._fail_streak = defaultdict(int)    # key -> consecutive failures
        self._locked_until = defaultdict(float) # key -> unlock timestamp

    def check(self, key, max_per_minute):
        """Return (allowed: bool, retry_after: int)."""
        now = time.time()
        with self._lock:
            # 1) Check lockout
            if key in self._locked_until and now < self._locked_until[key]:
                remaining = int(self._locked_until[key] - now) + 1
                return False, remaining

            # 2) Clean expired lockout
            if key in self._locked_until and now >= self._locked_until[key]:
                del self._locked_until[key]
                self._fail_streak.pop(key, None)

            # 3) Sliding window: keep only timestamps within last 60s
            window = now - 60
            self._timestamps[key] = [
                t for t in self._timestamps[key] if t > window
            ]

            if len(self._timestamps[key]) >= max_per_minute:
                return False, 60

            return True, 0

    def record(self, key, success):
        """Record an attempt result."""
        now = time.time()
        with self._lock:
            self._timestamps[key].append(now)

            if success:
                self._fail_streak.pop(key, None)
            else:
                self._fail_streak[key] = self._fail_streak.get(key, 0) + 1
                max_fail = SEC_CFG.get('max_failures', 5)
                if self._fail_streak[key] >= max_fail:
                    lockout = SEC_CFG.get('lockout_seconds', 600)
                    self._locked_until[key] = now + lockout
                    log.warning("Account locked for %ds: %s", lockout, key)

rate_limiter = RateLimiter()

# ---------------------------------------------------------------------------
# LDAP Helpers
# ---------------------------------------------------------------------------
def _tls_config():
    """Build Tls object based on config."""
    if LDAP_CFG.get('verify_ssl', False):
        return Tls(validate=ssl.CERT_REQUIRED)
    return Tls(validate=ssl.CERT_NONE)

def make_server(port=None, use_ssl=False):
    """Create ldap3 Server, trying each DC in order."""
    if port is None:
        port = LDAP_CFG['ldap_port']
    tls = _tls_config()
    for dc in LDAP_CFG['domain_controllers']:
        try:
            srv = Server(
                dc,
                port=port,
                use_ssl=use_ssl,
                tls=tls if use_ssl else None,
                connect_timeout=LDAP_CFG.get('connect_timeout', 5),
                get_info=ALL
            )
            return srv
        except Exception:
            continue
    return None

def try_bind(username, password):
    """
    Verify credentials by binding as the user.
    Returns (success: bool, error_msg: str|None).
    """
    full_user = f"{LDAP_CFG['domain_netbios']}\\{username}"
    for dc in LDAP_CFG['domain_controllers']:
        try:
            srv = Server(
                dc,
                port=LDAP_CFG['ldap_port'],
                connect_timeout=LDAP_CFG.get('connect_timeout', 5),
                get_info=ALL
            )
            conn = Connection(srv, user=full_user, password=password,
                              authentication=NTLM, auto_bind=True)
            conn.unbind()
            return True, None
        except LDAPBindError:
            return False, "用户名或密码错误"
        except LDAPSocketOpenError as e:
            log.warning("DC %s unreachable: %s", dc, e)
            continue
        except LDAPException as e:
            log.warning("LDAP error on %s: %s", dc, e)
            continue
    return False, "无法连接域控制器，请稍后重试"

def admin_bind():
    """Bind with admin credentials for search/modify operations."""
    srv = make_server(LDAP_CFG['ldap_port'], use_ssl=False)
    if not srv:
        raise LDAPSocketOpenError("No domain controller available")
    conn = Connection(
        srv,
        user=LDAP_CFG['bind_user'],
        password=LDAP_CFG['bind_password'],
        authentication=NTLM,
        auto_bind=True
    )
    return conn

def find_user_dn(conn, username):
    """Search for user DN by sAMAccountName."""
    conn.search(
        LDAP_CFG['base_dn'],
        f'(&(objectCategory=person)(objectClass=user)(sAMAccountName={username}))',
        search_scope=SUBTREE,
        attributes=['sAMAccountName']
    )
    if not conn.entries:
        return None
    return str(conn.entries[0].entry_dn)

def change_password_via_admin(username, current_password, new_password):
    """
    Change password using admin bind + LDAPS + unicodePwd attribute.
    This is the standard AD method: encode password as UTF-16LE with quotes,
    then do an LDAP modify on the unicodePwd attribute over LDAPS (port 636).
    """
    # Step 1: Admin bind on plain LDAP to search user DN
    conn = admin_bind()
    try:
        dn = find_user_dn(conn, username)
        if not dn:
            return False, "用户不存在"
    finally:
        conn.unbind()

    # Step 2: LDAPS connection for password modification
    ldaps_conn = None
    for dc in LDAP_CFG['domain_controllers']:
        try:
            srv = Server(
                dc,
                port=LDAP_CFG.get('ldaps_port', 636),
                use_ssl=True,
                tls=_tls_config(),
                connect_timeout=LDAP_CFG.get('connect_timeout', 5),
                get_info=ALL
            )
            ldaps_conn = Connection(
                srv,
                user=LDAP_CFG['bind_user'],
                password=LDAP_CFG['bind_password'],
                authentication=NTLM,
                auto_bind=True
            )
            break
        except LDAPSocketOpenError as e:
            log.warning("LDAPS failed on %s: %s", dc, e)
            continue
        except LDAPBindError as e:
            log.warning("LDAPS bind failed on %s: %s", dc, e)
            continue

    if not ldaps_conn:
        return False, "无法通过安全通道(LDAPS)连接域控制器，密码修改需要SSL连接"

    try:
        # AD unicodePwd: UTF-16LE encoded, wrapped in double quotes
        encoded_pwd = f'"{new_password}"'.encode('utf-16-le')
        ldaps_conn.modify(dn, {'unicodePwd': [(2, [encoded_pwd])]})  # 2 = REPLACE

        result = ldaps_conn.result
        if result.get('result') == 0:
            return True, None

        desc = result.get('description', '')
        msg = result.get('message', '')
        log.warning("Password change failed: %s %s", desc, msg)
        return False, _parse_ldap_error(desc + ' ' + msg)
    finally:
        ldaps_conn.unbind()

def _parse_ldap_error(msg):
    """Parse AD LDAP error messages into user-friendly Chinese text."""
    msg_lower = msg.lower()
    if '0000052d' in msg_lower or 'constraint' in msg_lower or 'history' in msg_lower:
        return '新密码与近期使用过的密码相同，请使用一个全新的密码'
    if '0000052c' in msg_lower or 'length' in msg_lower or 'too short' in msg_lower:
        return '密码长度不符合要求（至少8位）'
    if '0000052e' in msg_lower or 'complexity' in msg_lower:
        return '密码不符合复杂度要求（需包含大写、小写、数字、特殊字符中的至少3类）'
    if 'locked' in msg_lower:
        return '账户已被锁定，请联系管理员'
    if 'denied' in msg_lower or 'unauthorized' in msg_lower:
        return '权限不足，请联系管理员'
    if '00000056' in msg_lower:
        return '密码修改需要安全连接(LDAPS)，请联系管理员检查域控配置'
    return '密码修改失败，请检查密码是否符合安全规则后重试'

# ---------------------------------------------------------------------------
# Input Validation
# ---------------------------------------------------------------------------
USERNAME_RE = re.compile(r'^[a-zA-Z0-9_.\-]{1,64}$')

def validate_username(u):
    return bool(USERNAME_RE.match(u))

# ---------------------------------------------------------------------------
# API Routes
# ---------------------------------------------------------------------------
@app.route('/')
def index():
    return render_template('index.html',
                           domain_netbios=LDAP_CFG.get('domain_netbios', 'DOMAIN'),
                           favicon='/favicon.ico' if UI_CFG.get('favicon') else '',
                           footer_text=UI_CFG.get('footer_text', ''),
                           footer_link=UI_CFG.get('footer_link', ''),
                           username_help=UI_CFG.get('username_help', ''))

@app.route('/favicon.ico')
def favicon():
    """Serve favicon from configured path or static folder."""
    from flask import send_file, make_response
    import os
    fav_path = UI_CFG.get('favicon', '')
    if fav_path and os.path.isfile(fav_path):
        resp = make_response(send_file(fav_path))
        resp.headers['Cache-Control'] = 'no-cache'
        return resp
    static_fav = os.path.join(app.static_folder, 'favicon.ico')
    if os.path.isfile(static_fav):
        resp = make_response(send_file(static_fav))
        resp.headers['Cache-Control'] = 'no-cache'
        return resp
    return '', 204

@app.route('/api/verify', methods=['POST'])
def api_verify():
    """Verify current credentials."""
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get('username') or '').strip()
    password = data.get('password') or ''

    if not username or not password:
        return jsonify(success=False, message='用户名和密码不能为空')
    if not validate_username(username):
        return jsonify(success=False, message='用户名格式不正确')

    key = f'verify:{username.lower()}'
    limit = SEC_CFG.get('verify_rate_limit', 5)
    allowed, retry_after = rate_limiter.check(key, limit)
    if not allowed:
        if retry_after > 60:
            minutes = retry_after // 60
            return jsonify(success=False,
                           message=f'尝试失败次数过多，账户已临时锁定，请 {minutes} 分钟后重试')
        return jsonify(success=False, message=f'操作过于频繁，请 {retry_after} 秒后再试')

    ok, err = try_bind(username, password)
    rate_limiter.record(key, ok)

    if ok:
        return jsonify(success=True, message='验证通过')
    return jsonify(success=False, message=err)

@app.route('/api/change', methods=['POST'])
def api_change():
    """Change password via LDAPS admin bind."""
    data = request.get_json(force=True, silent=True) or {}
    username = (data.get('username') or '').strip()
    current_pwd = data.get('currentPassword') or ''
    new_pwd = data.get('newPassword') or ''

    if not username or not current_pwd or not new_pwd:
        return jsonify(success=False, message='参数不完整')
    if not validate_username(username):
        return jsonify(success=False, message='用户名格式不正确')
    if current_pwd == new_pwd:
        return jsonify(success=False, message='新密码不能与当前密码相同')

    key = f'change:{username.lower()}'
    limit = SEC_CFG.get('change_rate_limit', 3)
    allowed, retry_after = rate_limiter.check(key, limit)
    if not allowed:
        if retry_after > 60:
            minutes = retry_after // 60
            return jsonify(success=False,
                           message=f'操作过于频繁，请 {minutes} 分钟后再试')
        return jsonify(success=False, message=f'操作过于频繁，请 {retry_after} 秒后再试')

    # Verify current password first
    ok, err = try_bind(username, current_pwd)
    if not ok:
        rate_limiter.record(key, False)
        return jsonify(success=False, message='当前密码验证失败')

    # Change password via LDAPS
    try:
        changed, err = change_password_via_admin(username, current_pwd, new_pwd)
        rate_limiter.record(key, changed)
        if changed:
            log.info("Password changed successfully for user: %s", username)
            return jsonify(success=True, message='密码修改成功')
        return jsonify(success=False, message=err)
    except LDAPSocketOpenError:
        rate_limiter.record(key, False)
        return jsonify(success=False, message='无法连接域控制器，请稍后重试')
    except Exception as e:
        log.exception("Unexpected error changing password for %s", username)
        rate_limiter.record(key, False)
        return jsonify(success=False, message='密码修改失败，请稍后重试或联系管理员')

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if __name__ == '__main__':
    srv_cfg = config.get('server', {})
    host = os.environ.get('HOST', srv_cfg.get('host', '0.0.0.0'))
    port = int(os.environ.get('PORT', srv_cfg.get('port', 8080)))
    debug = os.environ.get('DEBUG', str(srv_cfg.get('debug', False))).lower() == 'true'

    log.info("Starting AD Password Reset Service on %s:%d", host, port)
    log.info("Domain controllers: %s", LDAP_CFG['domain_controllers'])
    log.info("Base DN: %s", LDAP_CFG['base_dn'])

    app.run(host=host, port=port, debug=debug)
