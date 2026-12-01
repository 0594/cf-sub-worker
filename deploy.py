#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CF 节点订阅系统 · 部署与运维 CLI

只依赖 Python 3.8+ 标准库，不需要 wrangler。

用法：
  python deploy.py init --password 后台密码      生成 config.json（随机订阅路径/口令/会话密钥）
  python deploy.py push worker                 上传或更新 Worker 脚本
  python deploy.py push kv                     把 config.json 和 nodes.json 写入 KV
  python deploy.py push all                    以上两步都做
  python deploy.py show                        查看线上后台地址与订阅链接
  python deploy.py reset 新密码                 重置后台登录密码（无需登录后台）
  python deploy.py check                       校验线上订阅链接是否可用

配置：同目录 deploy.config.json（从 deploy.config.example.json 复制后填写）
数据：同目录 config.json、nodes.json（本地真实数据，切勿提交到仓库）
"""

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import urllib.error
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
DEPLOY_FILE = os.path.join(BASE, 'deploy.config.json')
CONFIG_FILE = os.path.join(BASE, 'config.json')
NODES_FILE = os.path.join(BASE, 'nodes.json')
WORKER_FILE = os.path.join(BASE, 'worker.js')

API = 'https://api.cloudflare.com/client/v4'

UA_LIST = [
    'v2rayN', 'v2rayNG', 'v2ray', 'Shadowrocket', 'Clash', 'clash',
    'sing-box', 'SingBox', 'Stash', 'Quantumult', 'Surge', 'Kitsunebi',
    'Matsuri', 'NekoBox', 'SagerNet', 'Hiddify',
]


def die(msg):
    print('错误：' + msg, file=sys.stderr)
    sys.exit(1)


def read_json(path, hint):
    if not os.path.exists(path):
        die('缺少 %s（%s）' % (os.path.basename(path), hint))
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def load_deploy(require_all=True):
    cfg = read_json(DEPLOY_FILE, '从 deploy.config.example.json 复制后填写')
    if require_all:
        missing = [k for k in ('host', 'workerName', 'accountId', 'kvNamespaceId')
                   if not str(cfg.get(k) or '').strip()]
        if missing:
            die('deploy.config.json 里这些项还没填：' + '、'.join(missing))
    return cfg


def api_token(dep):
    token = str(dep.get('apiToken') or '').strip()
    if token:
        return token
    path = str(dep.get('apiTokenFile') or '').strip()
    if not path:
        die('deploy.config.json 里 apiToken 和 apiTokenFile 至少填一个')
    if not os.path.isabs(path):
        path = os.path.normpath(os.path.join(BASE, path))
    if not os.path.exists(path):
        die('Token 文件不存在：' + path)
    with open(path, encoding='utf-8') as f:
        lines = [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith('#')]
    for ln in lines:
        if ln.startswith('cfut_'):
            return ln
    if len(lines) == 1:
        return lines[0]
    die('Token 文件里找不到 Token（期望 cfut_ 开头，或整个文件只有一行）')


def cf(method, url, token, body=None, ctype='application/json'):
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header('Authorization', 'Bearer ' + token)
    if body is not None:
        req.add_header('Content-Type', ctype)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read().decode('utf-8') or '{}'
    except urllib.error.HTTPError as e:
        detail = e.read().decode('utf-8', 'replace')
        die('%s %s\nHTTP %s\n%s' % (method, url, e.code, detail[:1000]))
    except urllib.error.URLError as e:
        die('网络不可达：%s（%s）' % (url, e.reason))
    try:
        return json.loads(raw)
    except ValueError:
        return {'success': True, 'raw': raw}


def kv_url(dep, key):
    return '%s/accounts/%s/storage/kv/namespaces/%s/values/%s' % (
        API, dep['accountId'], dep['kvNamespaceId'], key)


def kv_get(dep, token, key):
    req = urllib.request.Request(kv_url(dep, key), method='GET')
    req.add_header('Authorization', 'Bearer ' + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read().decode('utf-8')
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        die('读 KV %s 失败 HTTP %s' % (key, e.code))
    except urllib.error.URLError as e:
        die('网络不可达：%s（%s）' % (kv_url(dep, key), e.reason))


def kv_put(dep, token, key, text):
    res = cf('PUT', kv_url(dep, key), token, text.encode('utf-8'), 'text/plain')
    if not res.get('success', True):
        die('写 KV %s 失败：%s' % (key, json.dumps(res, ensure_ascii=False)[:600]))


# 随机密码的字符池：故意去掉形近字符 0/O/1/l/I，符号只保留在 shell 和浏览器里不会误伤的
PWD_POOLS = (
    'abcdefghijkmnopqrstuvwxyz',
    'ABCDEFGHJKLMNPQRSTUVWXYZ',
    '23456789',
    '@#%+-_=',
)


def gen_password(length=24):
    """生成高强度随机密码：四类字符各至少一个，其余随机补齐，最后整体洗牌。"""
    if length < len(PWD_POOLS):
        raise ValueError('密码长度至少 %d 位' % len(PWD_POOLS))
    alphabet = ''.join(PWD_POOLS)
    chars = [secrets.choice(pool) for pool in PWD_POOLS]
    chars += [secrets.choice(alphabet) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return ''.join(chars)


def hash_password(password, salt_hex):
    return hashlib.pbkdf2_hmac(
        'sha256', password.encode('utf-8'), bytes.fromhex(salt_hex), 100000).hex()


def cmd_init(args, dep):
    if os.path.exists(CONFIG_FILE):
        die('config.json 已存在；要重建请先备份并删除它')
    generated = args.password is None
    password = gen_password() if generated else args.password
    if not generated and len(password) < 8:
        die('后台密码至少 8 位')
    admin = (args.admin_path or 'panel').strip().strip('/')
    if not admin:
        die('后台路径不能为空')
    salt = secrets.token_hex(16)
    cfg = {
        'path': secrets.token_hex(16),
        'token': secrets.token_hex(10),
        'adminPath': admin,
        'passSalt': salt,
        'passHash': hash_password(password, salt),
        'secret': secrets.token_hex(32),
        'uaCheck': True,
        'uaList': UA_LIST,
        'initialized': True,
    }
    with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.write('\n')
    host = str(dep.get('host') or '').strip()
    prefix = 'https://' + host if host and host != 'sub.example.com' else ''
    print('已生成 config.json')
    if generated:
        print('  后台密码 : %s   （随机生成，只显示这一次）' % password)
    print('  后台地址 : %s/%s' % (prefix, cfg['adminPath']))
    print('  订阅链接 : %s/%s/sub.txt?k=%s' % (prefix, cfg['path'], cfg['token']))
    if generated:
        print('请立刻把这串密码存进密码管理器；忘了就执行 python deploy.py reset 重新生成')
    print('下一步：把节点写进 nodes.json，再执行 python deploy.py push all')


def cmd_push_worker(dep, token):
    if not os.path.exists(WORKER_FILE):
        die('缺少 worker.js')
    with open(WORKER_FILE, encoding='utf-8') as f:
        js = f.read()
    meta = {
        'main_module': 'worker.js',
        'compatibility_date': dep.get('compatibilityDate') or '2024-11-01',
        'bindings': [{
            'type': 'kv_namespace',
            'name': 'KV',
            'namespace_id': dep['kvNamespaceId'],
        }],
    }
    boundary = '----cfsub' + secrets.token_hex(12)
    chunks = [
        ('--%s\r\n' % boundary).encode(),
        b'Content-Disposition: form-data; name="metadata"\r\n',
        b'Content-Type: application/json\r\n\r\n',
        json.dumps(meta).encode('utf-8'),
        ('\r\n--%s\r\n' % boundary).encode(),
        b'Content-Disposition: form-data; name="worker.js"; filename="worker.js"\r\n',
        b'Content-Type: application/javascript+module\r\n\r\n',
        js.encode('utf-8'),
        ('\r\n--%s--\r\n' % boundary).encode(),
    ]
    url = '%s/accounts/%s/workers/scripts/%s' % (API, dep['accountId'], dep['workerName'])
    res = cf('PUT', url, token, b''.join(chunks),
             'multipart/form-data; boundary=' + boundary)
    if not res.get('success', True):
        die('上传 Worker 失败：%s' % json.dumps(res, ensure_ascii=False)[:600])
    print('Worker %s 已更新' % dep['workerName'])


def load_local_data():
    cfg = read_json(CONFIG_FILE, '先执行 python deploy.py init --password 你的密码')
    nodes = read_json(NODES_FILE, '从 nodes.example.json 复制后填写；没有节点就写 []')
    if not isinstance(nodes, list):
        die('nodes.json 顶层必须是数组')
    for i, nd in enumerate(nodes):
        if not isinstance(nd, dict):
            die('nodes.json 第 %d 条不是对象' % (i + 1))
        if not nd.get('raw') and not nd.get('address'):
            die('nodes.json 第 %d 条既没有 raw 也没有 address' % (i + 1))
    return cfg, nodes


def cmd_push_kv(dep, token, cfg, nodes):
    kv_put(dep, token, 'config', json.dumps(cfg, ensure_ascii=False, indent=2))
    print('config   已写入 KV（后台路径 /%s）' % cfg.get('adminPath'))
    kv_put(dep, token, 'nodes', json.dumps(nodes, ensure_ascii=False, indent=2))
    print('nodes    已写入 KV（%d 条）' % len(nodes))


def cmd_show(dep, token):
    raw = kv_get(dep, token, 'config')
    if not raw:
        die('KV 里还没有 config，先执行 python deploy.py push all')
    cfg = json.loads(raw)
    print('后台地址 : https://%s/%s' % (dep['host'], cfg.get('adminPath')))
    print('订阅链接 : https://%s/%s/sub.txt?k=%s' % (
        dep['host'], cfg.get('path'), cfg.get('token')))
    print('UA 校验  : %s' % ('开' if cfg.get('uaCheck') else '关'))
    nodes = kv_get(dep, token, 'nodes')
    if nodes:
        try:
            print('节点数量 : %d 条' % len(json.loads(nodes)))
        except ValueError:
            pass


def cmd_reset(dep, token, new_password=None):
    generated = new_password is None
    if generated:
        new_password = gen_password()
    elif len(new_password) < 8:
        die('新密码至少 8 位')
    raw = kv_get(dep, token, 'config')
    if not raw:
        die('KV 里还没有 config')
    cfg = json.loads(raw)
    salt = secrets.token_hex(16)
    cfg['passSalt'] = salt
    cfg['passHash'] = hash_password(new_password, salt)
    kv_put(dep, token, 'config', json.dumps(cfg, ensure_ascii=False, indent=2))
    print('密码已重置，后台：https://%s/%s' % (dep['host'], cfg.get('adminPath')))
    if generated:
        print('  新密码 : %s   （随机生成，只显示这一次）' % new_password)
        print('请立刻把这串密码存进密码管理器')
    print('注意：KV 约 60 秒后才在全部边缘生效，期间旧密码可能仍可用')


def cmd_check(dep, token):
    raw = kv_get(dep, token, 'config')
    if not raw:
        die('KV 里还没有 config')
    cfg = json.loads(raw)
    url = 'https://%s/%s/sub.txt?k=%s' % (dep['host'], cfg['path'], cfg['token'])
    req = urllib.request.Request(url)
    req.add_header('User-Agent', (cfg.get('uaList') or ['v2rayN'])[0] + '/1.0')
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        die('订阅拉取失败 HTTP %s（检查 path/token 是否被改过、UA 白名单是否命中）' % e.code)
    except urllib.error.URLError as e:
        die('订阅域名不可达：%s（%s）' % (url, e.reason))
    text = body
    if '://' not in text:
        try:
            text = base64.b64decode(body + '=' * (-len(body) % 4)).decode('utf-8', 'replace')
        except Exception:
            pass
    print('订阅正常：HTTP 200，%d 字节，%d 条节点'
          % (len(body.encode('utf-8')), text.count('://')))


def build_parser():
    p = argparse.ArgumentParser(
        prog='deploy.py',
        description='CF 节点订阅系统部署与运维（纯标准库，不需要 wrangler）')
    sub = p.add_subparsers(dest='cmd')

    p_init = sub.add_parser('init', help='生成 config.json')
    p_init.add_argument('--password',
                        help='后台登录密码（至少 8 位）；不填则随机生成 24 位高强度密码')
    p_init.add_argument('--admin-path', default='panel', help='后台路径，默认 panel')

    p_push = sub.add_parser('push', help='上传 Worker 或写入 KV')
    p_push.add_argument('target', choices=['worker', 'kv', 'all'])

    sub.add_parser('show', help='查看线上后台地址与订阅链接')

    p_reset = sub.add_parser('reset', help='重置后台密码')
    p_reset.add_argument('password', nargs='?',
                         help='新密码（至少 8 位）；不填则随机生成 24 位高强度密码')

    sub.add_parser('check', help='校验线上订阅链接')
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 1

    if args.cmd == 'init':
        cmd_init(args, load_deploy(require_all=False))
        return 0

    dep = load_deploy()
    token = api_token(dep)

    if args.cmd == 'push':
        if args.target == 'worker':
            cmd_push_worker(dep, token)
        elif args.target == 'kv':
            cfg, nodes = load_local_data()
            cmd_push_kv(dep, token, cfg, nodes)
        else:
            cfg, nodes = load_local_data()
            cmd_push_worker(dep, token)
            cmd_push_kv(dep, token, cfg, nodes)
    elif args.cmd == 'show':
        cmd_show(dep, token)
    elif args.cmd == 'reset':
        cmd_reset(dep, token, args.password)
    elif args.cmd == 'check':
        cmd_check(dep, token)
    return 0


if __name__ == '__main__':
    sys.exit(main())
