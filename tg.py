"""Telegram copies for paste.denwix.com, run by GitHub Actions.

  python tg.py store    split a pool file into 19 MB pieces, send them to
                        the private group, report them to the Worker
  python tg.py restore  fetch the pieces back and write them into R2 (through
                        the Worker) as one file

Bot API only: 50 MB per upload and 20 MB per download, so 19 MB pieces need
no MTProto keys. Settings come from the environment: TG_BOT_TOKEN,
TG_CHAT_ID, RELAY_SECRET and WORKER; the job itself is read from the event
file, never from the environment, so it does not show in the public log.
Nothing here prints a file name, job id or link: the repository is public.
"""
import hashlib, hmac, io, json, os, re, sys, time
import requests

T = os.environ['TG_BOT_TOKEN']
CHAT = os.environ['TG_CHAT_ID']
SECRET = os.environ['RELAY_SECRET'].encode()
WORKER = os.environ['WORKER'].rstrip('/')
P = json.load(open(os.environ['GITHUB_EVENT_PATH'], encoding='utf-8'))['client_payload']
JOB = P['id']
PIECE = 19 * 1024 * 1024
API = 'https://api.telegram.org/bot' + T


def clean(text):
    """An error message with every link and id taken out."""
    text = re.sub(r'https?://\S+', '<url>', str(text))
    return re.sub(r'[a-f0-9]{32}', '<id>', text)[:200]


def signed(path, body):
    raw = json.dumps(body, separators=(',', ':'))
    ts = str(int(time.time()))
    sig = hmac.new(SECRET, (ts + '.' + raw).encode(), hashlib.sha256).hexdigest()
    r = requests.post(WORKER + path, data=raw, timeout=60,
                      headers={'content-type': 'application/json', 'x-ts': ts, 'x-sig': sig})
    r.raise_for_status()
    return r.json()


def tg(method, tries=8, **kw):
    for n in range(tries):
        try:
            r = requests.post(API + '/' + method, timeout=300, **kw)
            j = r.json()
        except (requests.RequestException, ValueError) as e:
            j = {'ok': False, 'description': clean(e)}
        if j.get('ok'):
            return j['result']
        wait = (j.get('parameters') or {}).get('retry_after')
        time.sleep(int(wait) + 1 if wait else 5 * (n + 1))
        if 'files' in kw:
            for f in kw['files'].values():
                f[1].seek(0)
    raise RuntimeError(method + ': ' + clean(j.get('description'))[:150])


def store():
    name = P['name']
    path = 'src.bin'
    with requests.get(P['url'], stream=True, timeout=60) as r:
        r.raise_for_status()
        with open(path, 'wb') as f:
            for c in r.iter_content(1 << 20):
                f.write(c)
    size = os.path.getsize(path)
    if size <= 0:
        raise RuntimeError('empty source')
    n = (size + PIECE - 1) // PIECE
    parts = []
    try:
        send_pieces(name, path, n, parts)
    except Exception:
        # Pieces already in the group but never reported would stay there for
        # good (nothing knows their ids), so they go before the failure is told.
        drop([x['m'] for x in parts])
        raise
    # Reported with retries: once the Worker has the ids it owns their
    # deletion (at the paste's expiry, or at once if the job is already over).
    for t in range(4):
        try:
            signed('/tg/done', {'id': JOB, 'parts': parts, 'size': size})
            break
        except Exception:  # noqa: BLE001
            if t == 3:
                drop([x['m'] for x in parts])
                raise
            time.sleep(10 * (t + 1))
    print('stored', size, 'bytes in', n, 'pieces')


def drop(ids):
    for i in range(0, len(ids), 100):
        try:
            tg('deleteMessages', tries=3, json={'chat_id': CHAT, 'message_ids': ids[i:i + 100]})
        except Exception as e:  # noqa: BLE001 - best effort, reported in the log
            print('could not delete pieces', clean(e), flush=True)


def send_pieces(name, path, n, parts):
    with open(path, 'rb') as src:
        for i in range(n):
            buf = io.BytesIO(src.read(PIECE))
            res = tg('sendDocument', data={'chat_id': CHAT, 'disable_notification': 'true',
                                           'caption': '%s  %d/%d  #%s' % (name[:200], i + 1, n, JOB[:8])},
                     files={'document': ('%s.%04d' % (JOB[:12], i), buf)})
            doc = res.get('document') or {}
            parts.append({'m': res['message_id'], 'f': doc['file_id'], 's': doc.get('file_size', 0)})
            print('piece', i + 1, '/', n, flush=True)
            time.sleep(3.2)  # groups take about 20 messages a minute


def restore():
    info = signed('/tg/rinit', {'id': JOB})
    done = set(info.get('done') or [])
    for i, fid in enumerate(info['parts']):
        if i in done:
            continue
        for n in range(5):
            try:
                fp = tg('getFile', data={'file_id': fid})['file_path']
                data = requests.get('https://api.telegram.org/file/bot%s/%s' % (T, fp), timeout=300).content
                ts = str(int(time.time()))
                sig = hmac.new(SECRET, ('%s.%s.%d' % (ts, JOB, i)).encode(), hashlib.sha256).hexdigest()
                r = requests.put(WORKER + '/tg/part', params={'id': JOB, 'i': i}, data=data, timeout=300,
                                 headers={'x-ts': ts, 'x-sig': sig, 'content-type': 'application/octet-stream'})
                r.raise_for_status()
                break
            except Exception as e:  # noqa: BLE001 - retried, then reported
                if n == 4:
                    raise
                print('retry piece', i, clean(e)[:120], flush=True)
                time.sleep(5 * (n + 1))
        print('piece', i + 1, '/', len(info['parts']), flush=True)
    signed('/tg/rdone', {'id': JOB})
    print('restored')


if __name__ == '__main__':
    mode = sys.argv[1]
    try:
        store() if mode == 'store' else restore()
    except Exception as e:  # noqa: BLE001
        print('FAILED', clean(e))
        try:
            signed('/tg/fail' if mode == 'store' else '/tg/rfail', {'id': JOB, 'msg': clean(e)})
        finally:
            sys.exit(1)
