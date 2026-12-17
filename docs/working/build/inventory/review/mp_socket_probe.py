"""Does ProcessPoolExecutor create sockets? Simulates pytest-socket by making socket.socket raise."""
import socket, sys, multiprocessing as mp
from concurrent.futures import ProcessPoolExecutor

class Blocked(Exception):
    pass

_orig = socket.socket
class GuardedSocket(_orig):
    def __init__(self, *a, **k):
        raise Blocked(f"socket blocked: args={a} kwargs={k}")

def square(x):
    return x * x

if __name__ == "__main__":
    socket.socket = GuardedSocket
    for method in ("spawn", "forkserver", "fork"):
        try:
            with ProcessPoolExecutor(max_workers=2, mp_context=mp.get_context(method)) as ex:
                r = list(ex.map(square, range(4)))
            print(sys.version.split()[0], method, "OK", r)
        except Exception as e:
            print(sys.version.split()[0], method, "FAILED:", type(e).__name__, str(e)[:100])
