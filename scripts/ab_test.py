"""A/B: real Flask app on redis-py, Redis 6379 vs satisfy 7777."""
import os, sys, time, statistics, threading, requests

N_SHORTEN = 300
N_REDIRECT = 1200
THREADS = 8

def run_app(port_redis):
    """launch flask app subprocess pointed at a backend"""
    import subprocess
    env = dict(os.environ, REDIS_HOST='127.0.0.1', REDIS_PORT=str(port_redis))
    p = subprocess.Popen(
        [sys.executable, '-c',
         'from urlshort.app import app; app.run(port=5000, threaded=True)'],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            requests.get('http://127.0.0.1:5000/', timeout=1)
            return p
        except Exception:
            time.sleep(0.1)
    p.kill()
    raise RuntimeError('app did not come up')

def load():
    codes = []
    lat = []
    errs = 0
    def worker(tid):
        nonlocal errs
        for i in range(tid, N_SHORTEN, THREADS):
            t0 = time.perf_counter()
            r = requests.post('http://127.0.0.1:5000/shorten',
                              json={'long_url': f'https://ex.com/{tid}/{i}'}, timeout=10)
            lat.append(time.perf_counter() - t0)
            if r.status_code == 200:
                codes.append(r.json()['short_url'].rsplit('/', 1)[-1])
            else:
                errs += 1
    ts = [threading.Thread(target=worker, args=(i,)) for i in range(THREADS)]
    t0 = time.perf_counter()
    [t.start() for t in ts]; [t.join() for t in ts]
    w_shorten = time.perf_counter() - t0

    lat2 = []
    def worker2(tid):
        nonlocal errs
        for i in range(tid, N_REDIRECT, THREADS):
            c = codes[i % len(codes)]
            t0 = time.perf_counter()
            r = requests.get(f'http://127.0.0.1:5000/{c}',
                             allow_redirects=False, timeout=10)
            lat2.append(time.perf_counter() - t0)
            if r.status_code not in (301, 302):
                errs += 1
    ts = [threading.Thread(target=worker2, args=(i,)) for i in range(THREADS)]
    t0 = time.perf_counter()
    [t.start() for t in ts]; [t.join() for t in ts]
    w_redirect = time.perf_counter() - t0
    return w_shorten, w_redirect, errs, lat + lat2

results = {}
for name, port in [('redis-8.0.5', 6379), ('satisfy', 7777)]:
    p = run_app(port)
    try:
        ws, wr, errs, lat = run_load = load()
        rps = (N_SHORTEN + N_REDIRECT) / (ws + wr)
        p50 = statistics.median(lat) * 1000
        p99 = sorted(lat)[int(len(lat) * 0.99)] * 1000
        results[name] = (rps, p50, p99, errs)
        print(f'{name:12} rps={rps:7.0f} p50={p50:6.2f}ms p99={p99:6.2f}ms errors={errs}')
    finally:
        p.kill()
