"""A sitecustomize that stops every attempt to reach the network.

This is put on the path while the tests run, so that any test that tries
to open a socket fails loudly instead of quietly depending on the
internet. It is how the network dependent tests were found.
"""
import socket

_real_socket = socket.socket
_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex
_real_getaddrinfo = socket.getaddrinfo
_real_create_connection = socket.create_connection


class NetworkBlocked(RuntimeError):
    """Raised when a test tries to use the network."""


def blocked(*args, **kwargs):
    raise NetworkBlocked(
        "the network was used during a test: " + repr(args[:2]))


def _is_local(address):
    """Allow the loopback address, so local test servers still work."""
    try:
        if isinstance(address, tuple) and address:
            host = address[0]
        else:
            host = address
        return str(host) in ("127.0.0.1", "::1", "localhost")
    except Exception:
        return False


def guarded_connect(self, address):
    if _is_local(address):
        return _real_connect(self, address)
    raise NetworkBlocked(f"the network was used: {address!r}")


def guarded_connect_ex(self, address):
    if _is_local(address):
        return _real_connect_ex(self, address)
    raise NetworkBlocked(f"the network was used: {address!r}")


def guarded_getaddrinfo(host, *args, **kwargs):
    if str(host) in ("127.0.0.1", "::1", "localhost", None):
        return _real_getaddrinfo(host, *args, **kwargs)
    raise NetworkBlocked(f"the network was used to look up {host!r}")


def guarded_create_connection(address, *args, **kwargs):
    if _is_local(address):
        return _real_create_connection(address, *args, **kwargs)
    raise NetworkBlocked(f"the network was used: {address!r}")


socket.socket.connect = guarded_connect
socket.socket.connect_ex = guarded_connect_ex
socket.getaddrinfo = guarded_getaddrinfo
socket.create_connection = guarded_create_connection
