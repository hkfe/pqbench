"""Per-context TLS group selection and the negotiated group name, for Python's ssl module.

Python (up to 3.14) has no ``SSLContext.set_groups()`` and no ``SSLSocket.group()``. The demo needs
both: the classical mode must send a ONE-segment ClientHello (X25519 key share only), and the UI
shows the group the server actually negotiated. We call OpenSSL directly through ctypes on the very
``SSL_CTX`` / ``SSL`` objects Python's ``_ssl`` module owns:

    SSL_CTX_set1_groups_list(ctx, "X25519")   == SSL_CTX_ctrl(ctx, SSL_CTRL_SET_GROUPS_LIST=92, 0, list)
    SSL_get_negotiated_group(ssl)             == SSL_ctrl(ssl, SSL_CTRL_GET_NEGOTIATED_GROUP=134, 0, NULL)
    SSL_group_to_name(ssl, nid)               (a real function in OpenSSL >= 3.0)

The pointers are read from the CPython objects: ``PySSLContext`` is ``{PyObject_HEAD; SSL_CTX *ctx}``
and ``PySSLSocket`` is ``{PyObject_HEAD; PyObject *Socket; SSL *ssl}``. ``object.__basicsize__`` is
the size of ``PyObject_HEAD`` on this build (also on free-threaded builds). Every call is checked:
``set_groups`` raises if OpenSSL refuses the list, so a mode can never silently fall back.
"""
from __future__ import annotations

import ctypes
import ssl
import _ssl

_HEAD = object.__basicsize__
_PTR = ctypes.sizeof(ctypes.c_void_p)
SSL_CTRL_SET_GROUPS_LIST = 92
SSL_CTRL_GET_NEGOTIATED_GROUP = 134

_lib = ctypes.CDLL(_ssl.__file__)  # dlsym on this handle also searches its libssl dependency
_lib.SSL_CTX_ctrl.restype = ctypes.c_long
_lib.SSL_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
_lib.SSL_ctrl.restype = ctypes.c_long
_lib.SSL_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
_lib.SSL_group_to_name.restype = ctypes.c_char_p
_lib.SSL_group_to_name.argtypes = [ctypes.c_void_p, ctypes.c_int]


def _ptr_at(obj: object, offset: int) -> int:
    return ctypes.c_void_p.from_address(id(obj) + offset).value or 0


def _ctx_ptr(ctx: ssl.SSLContext) -> int:
    p = _ptr_at(ctx, _HEAD)
    if not p:
        raise RuntimeError("could not locate SSL_CTX")
    return p


def set_groups(ctx: ssl.SSLContext, groups: str) -> None:
    """Restrict the key-exchange groups (and key shares) of ``ctx``, e.g. ``"X25519"``."""
    buf = ctypes.create_string_buffer(groups.encode())
    if _lib.SSL_CTX_ctrl(_ctx_ptr(ctx), SSL_CTRL_SET_GROUPS_LIST, 0, ctypes.cast(buf, ctypes.c_void_p)) != 1:
        raise RuntimeError(f"OpenSSL refused groups {groups!r} ({ssl.OPENSSL_VERSION})")


def negotiated_group(sock: ssl.SSLSocket | ssl.SSLObject) -> str | None:
    """The key-exchange group of a completed handshake, e.g. ``"X25519MLKEM768"``."""
    inner = getattr(sock, "_sslobj", None)
    if inner is None:
        return None
    ssl_ptr = _ptr_at(inner, _HEAD + _PTR)
    if not ssl_ptr:
        return None
    nid = _lib.SSL_ctrl(ssl_ptr, SSL_CTRL_GET_NEGOTIATED_GROUP, 0, None)
    if nid <= 0:
        return None
    name = _lib.SSL_group_to_name(ssl_ptr, int(nid))
    return name.decode() if name else f"nid {nid}"


def require_pq_openssl() -> None:
    if ssl.OPENSSL_VERSION_INFO < (3, 5):
        raise SystemExit(f"{ssl.OPENSSL_VERSION} has no X25519MLKEM768: OpenSSL >= 3.5 is needed")
