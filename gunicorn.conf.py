"""
TorLoader - Gunicorn Production Configuration
Single-process multi-threaded (gthread) model keeps the background DownloadEngine
and SFTP transfer workers unified in memory with ~100 MB RAM footprint on ARM/SBCs.
"""
import os
import sys

if "MALLOC_ARENA_MAX" not in os.environ:
    os.environ["MALLOC_ARENA_MAX"] = "2"

if sys.platform.startswith("linux"):
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6")
        libc.mallopt(-8, 2)
    except Exception:
        pass

bind = os.environ.get("GUNICORN_BIND", "0.0.0.0:5443")
workers = int(os.environ.get("GUNICORN_WORKERS", "1"))
worker_class = "gthread"
threads = int(os.environ.get("GUNICORN_THREADS", "12"))
timeout = int(os.environ.get("GUNICORN_TIMEOUT", "180"))
graceful_timeout = 30
keepalive = 5

# Disable forced worker recycling (max_requests = 0) so active in-process downloads
# and SFTP transfers are never killed mid-stream.
max_requests = 0
max_requests_jitter = 0
preload_app = False

if os.path.exists("/dev/shm"):
    worker_tmp_dir = "/dev/shm"

accesslog = "-"
errorlog = "-"
loglevel = os.environ.get("GUNICORN_LOG_LEVEL", "info")
proc_name = "torloader_server"
