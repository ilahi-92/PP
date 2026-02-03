#!/usr/bin/env python3
from flask import Flask, render_template, jsonify, request, Response, session
import requests
import csv
from io import StringIO
from functools import wraps
import secrets

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

# Zabbix API Configuration
ZABBIX_URL = "http://198.19.23.19/zabbix/api_jsonrpc.php"

def zabbix_login(username, password):
    """Login to Zabbix with provided credentials and return auth token"""
    try:
        response = requests.post(ZABBIX_URL, json={
            "jsonrpc": "2.0",
            "method": "user.login",
            "params": {"username": username, "password": password},
            "id": 1
        })
        result = response.json()

        if 'result' in result:
            return result['result']
        else:
            return None
    except Exception as e:
        print(f"Login failed: {e}")
        return None

def require_auth(f):
    """Decorator to require authentication for routes"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'auth_token' not in session or 'username' not in session:
            return jsonify({'error': 'Unauthorized'}), 401
        return f(*args, **kwargs)
    return decorated_function

def get_host_items(auth, hostid):
    """Get all security monitoring items for a host - UPDATED for Windows + Linux"""
    item_keys = [
        # Windows keys
        'windows.lastpatch',
        'windows.patchversion',
        # Linux keys
        'linux.lastpatch',
        'linux.patchversion',
        # Security tools (same for both)
        'security.crowdstrike',
        'security.tenable',
        'security.wazuh',
        'security.mfa',
        'system.location',
        'system.osversion'
    ]

    try:
        response = requests.post(ZABBIX_URL, json={
            "jsonrpc": "2.0",
            "method": "item.get",
            "params": {
                "output": ["itemid", "key_", "lastvalue", "lastclock"],
                "hostids": hostid,
                "filter": {"key_": item_keys}
            },
            "auth": auth,
            "id": 3
        })
        items = response.json()['result']

        item_dict = {}
        for item in items:
            item_dict[item['key_']] = item.get('lastvalue', 'N/A')

        # Try Windows keys first, fallback to Linux keys
        patch_version = item_dict.get('windows.patchversion',
                                     item_dict.get('linux.patchversion', 'N/A'))
        last_patch_date = item_dict.get('windows.lastpatch',
                                        item_dict.get('linux.lastpatch', 'N/A'))

        return {
            'location': item_dict.get('system.location', 'N/A'),
            'os_version': item_dict.get('system.osversion', 'N/A'),
            'patch_version': patch_version,
            'last_patch_date': last_patch_date,
            'backup': 'N/A',
            'wazuh': item_dict.get('security.wazuh', 'N/A'),
            'mfa': item_dict.get('security.mfa', 'N/A'),
            'crowdstrike': item_dict.get('security.crowdstrike', 'N/A'),
            'tenable': item_dict.get('security.tenable', 'N/A'),
            'vasec_clearance': 'N/A',
            'wincollect': 'N/A'
        }
    except Exception as e:
        print(f"Error getting items for host {hostid}: {e}")
        return {
            'location': 'N/A', 'os_version': 'N/A', 'patch_version': 'N/A',
            'last_patch_date': 'N/A', 'backup': 'N/A', 'wazuh': 'N/A',
            'mfa': 'N/A', 'crowdstrike': 'N/A', 'tenable': 'N/A',
            'vasec_clearance': 'N/A', 'wincollect': 'N/A'
        }

def get_all_hosts(auth_token):
    """Get all hosts with their item values using provided auth token"""
    try:
        response = requests.post(ZABBIX_URL, json={
            "jsonrpc": "2.0",
            "method": "host.get",
            "params": {
                "output": ["hostid", "host", "name", "status"],
                "selectInterfaces": ["ip"],
                "selectGroups": ["name"],
                "selectParentTemplates": ["name"]
            },
            "auth": auth_token,
            "id": 2
        })
        hosts = response.json()['result']
    except Exception as e:
        print(f"Error getting hosts: {e}")
        return []

    hosts_data = []
    for host in hosts:
        ip = host['interfaces'][0]['ip'] if host['interfaces'] else 'N/A'
        status = 'Monitored' if host['status'] == '0' else 'Disabled'

        templates = [t['name'].lower() for t in host.get('parentTemplates', [])]

        is_windows = any('windows' in tmpl for tmpl in templates)
        is_linux = any('linux' in tmpl for tmpl in templates)

        items = get_host_items(auth_token, host['hostid'])

        hosts_data.append({
            'name': host['name'],
            'ip': ip,
            'status': status,
            'is_windows': is_windows,
            'is_linux': is_linux,
            **items
        })

    return hosts_data

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/login', methods=['POST'])
def api_login():
    """API endpoint to authenticate users against Zabbix"""
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({'success': False, 'message': 'Username and password required'}), 400

    auth_token = zabbix_login(username, password)

    if auth_token:
        session['auth_token'] = auth_token
        session['username'] = username
        return jsonify({'success': True, 'username': username})
    else:
        return jsonify({'success': False, 'message': 'Invalid credentials or Zabbix connection failed'}), 401

@app.route('/api/logout', methods=['POST'])
def api_logout():
    """API endpoint to logout user"""
    session.clear()
    return jsonify({'success': True})

@app.route('/api/check-session', methods=['GET'])
def check_session():
    """Check if user has active session"""
    if 'username' in session and 'auth_token' in session:
        return jsonify({'authenticated': True, 'username': session['username']})
    else:
        return jsonify({'authenticated': False})

@app.route('/api/hosts')
@require_auth
def api_hosts():
    """API endpoint to get all hosts with their data"""
    host_type = request.args.get('type', 'all').lower()
    auth_token = session.get('auth_token')

    hosts = get_all_hosts(auth_token)

    print(f"[API] Requested type: {host_type}")
    print(f"[API] Total hosts before filter: {len(hosts)}")

    if host_type == 'windows':
        hosts = [h for h in hosts if h.get('is_windows', False)]
    elif host_type == 'linux':
        hosts = [h for h in hosts if h.get('is_linux', False)]

    print(f"[API] Hosts after filter: {len(hosts)}")

    for host in hosts:
        host.pop('is_windows', None)
        host.pop('is_linux', None)

    return jsonify(hosts)

@app.route('/api/export')
@require_auth
def export_csv():
    """Export data as CSV"""
    auth_token = session.get('auth_token')
    hosts = get_all_hosts(auth_token)

    output = StringIO()
    writer = csv.writer(output)

    writer.writerow([
        'Name', 'IP Address', 'Compliance %', 'Location', 'OS Version', 'Status',
        'Patch Version', 'Last Patch Date', 'Wazuh', 'MFA',
        'CrowdStrike', 'Tenable'
    ])

    for host in hosts:
        writer.writerow([
            host.get('name', 'N/A'),
            host.get('ip', 'N/A'),
            '',
            host.get('location', 'N/A'),
            host.get('os_version', 'N/A'),
            host.get('status', 'N/A'),
            host.get('patch_version', 'N/A'),
            host.get('last_patch_date', 'N/A'),
            host.get('wazuh', 'N/A'),
            host.get('mfa', 'N/A'),
            host.get('crowdstrike', 'N/A'),
            host.get('tenable', 'N/A')
        ])

    output.seek(0)
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={
            'Content-Disposition': 'attachment; filename=zabbix_hosts.csv'
        }
    )

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)