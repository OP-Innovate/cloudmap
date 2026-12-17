"""Probe which operations the prototype egress guard blocks (record mode, no real network needed)."""
import sys, os
sys.path.insert(0, sys.argv[1])
from cmrecon import egress
seen = []
def spy(ev, args):
    if ev.startswith(("socket", "os.", "subprocess", "http", "urllib", "ctypes", "_posixsubprocess", "sys.addaudithook", "pty", "multiprocessing")):
        seen.append(ev)
sys.addaudithook(spy)
journal = []
egress.install_egress_guard("raise", journal)
import socket
def attempt(name, fn):
    seen.clear()
    try:
        fn()
        r = "ALLOWED"
    except egress.EgressBlocked:
        r = "BLOCKED"
    except Exception as e:
        r = f"other:{type(e).__name__}:{str(e)[:60]}"
    print(f"{name:42} {r:10} events={sorted(set(seen))[:6]}")
attempt("socket.socket() default", lambda: socket.socket())
attempt("socket.socket(AF_UNIX)", lambda: socket.socket(socket.AF_UNIX).close())
attempt("socket.socketpair()", lambda: [s.close() for s in socket.socketpair()])
attempt("socket.create_connection", lambda: socket.create_connection(("192.0.2.1", 9), timeout=0.01))
attempt("getaddrinfo numeric", lambda: socket.getaddrinfo("192.0.2.1", 80))
attempt("gethostname", lambda: socket.gethostname())
attempt("os.system", lambda: os.system("true"))
attempt("os.popen", lambda: os.popen("true").read())
attempt("os.fork", lambda: os.fork())
attempt("os.posix_spawn", lambda: os.posix_spawn("/bin/true", ["true"], os.environ))
attempt("os.spawnv", lambda: os.spawnv(os.P_WAIT, "/bin/true", ["true"]))
attempt("subprocess.run", lambda: __import__("subprocess").run(["true"]))
attempt("urllib.request.urlopen", lambda: __import__("urllib.request").request.urlopen("http://192.0.2.1/", timeout=0.01))
attempt("http.client connect", lambda: __import__("http.client").client.HTTPConnection("192.0.2.1", timeout=0.01).connect())
attempt("platform.architecture", lambda: __import__("platform").architecture())
attempt("platform.platform", lambda: __import__("platform").platform())
attempt("uuid.uuid1", lambda: __import__("uuid").uuid1())
attempt("uuid.getnode", lambda: __import__("uuid").getnode())
attempt("import asyncio + new loop", lambda: __import__("asyncio").new_event_loop().close())
attempt("import ssl", lambda: __import__("ssl"))
attempt("multiprocessing Pool(fork)", lambda: __import__("multiprocessing").get_context("fork").Pool(1).close())
attempt("concurrent ProcessPool", lambda: __import__("concurrent.futures").futures.ProcessPoolExecutor(1).submit(int, 1).result())
def ctypes_connect():
    import ctypes, ctypes.util
    libc = ctypes.CDLL(ctypes.util.find_library("c"))
    fd = libc.socket(2, 1, 0)
    return fd
attempt("ctypes libc.socket (bypass?)", ctypes_connect)
print("journal entries:", len(journal))
