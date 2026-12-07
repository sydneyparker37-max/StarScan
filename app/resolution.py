"""Resolve a host once, then scan the address that was checked.

The scope gate authorises a *name*; a scanner opens a socket to whatever that
name resolves to at that moment. In between, DNS can change (rebinding, a stale
record, a zone someone else controls), so the worker resolves the host itself
before it starts a tool and hands the tool the validated address
(:func:`app.scope.pin_resolved_address`).

This module owns only the lookup; the policy about which addresses are
acceptable lives with the rest of the gate in ``app.scope``. Failure to resolve
is a :class:`~app.scope.ScopeViolation` with ``DNS_RESOLUTION_FAILED`` because an
address nobody can name is an address nobody authorised.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Callable, Iterable

from app.scope import (
    DNS_RESOLUTION_FAILED,
    INVALID_HOST,
    ScopeViolation,
    normalise_host,
)

# Injected in tests: (host, port) -> addresses. The real one is getaddrinfo.
Resolver = Callable[[str, "int | None"], Iterable[str]]


def system_resolver(host: str, port: int | None = None) -> list[str]:
    """The operating system's resolver, IPv4 and IPv6, one lookup."""

    infos = socket.getaddrinfo(host, port or 0, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def resolve_addresses(
    host: str,
    *,
    port: int | None = None,
    resolver: Resolver | None = None,
) -> tuple[str, ...]:
    """Return the normalised, de-duplicated addresses ``host`` resolves to.

    An IP literal is returned as itself without a DNS query, so a job aimed at an
    approved address never depends on a resolver.
    """

    host_n = normalise_host(host)
    if not host_n:
        raise ScopeViolation(INVALID_HOST, "Empty host", host=host)

    try:
        literal = ipaddress.ip_address(host_n)
    except ValueError:
        pass
    else:
        return (str(literal),)

    try:
        raw = list((resolver or system_resolver)(host_n, port))
    except OSError as exc:
        raise ScopeViolation(
            DNS_RESOLUTION_FAILED,
            f"{host_n} could not be resolved: {exc}",
            host=host_n,
        ) from exc

    addresses: set[str] = set()
    for value in raw:
        text = str(value).strip().split("%", 1)[0]
        if not text:
            continue
        try:
            addresses.add(str(ipaddress.ip_address(text)))
        except ValueError:
            # A resolver answering something that is not an address is not a
            # reason to guess: the address simply does not count.
            continue

    if not addresses:
        raise ScopeViolation(
            DNS_RESOLUTION_FAILED,
            f"{host_n} resolved to no usable address",
            host=host_n,
        )

    return tuple(sorted(addresses, key=lambda value: (ipaddress.ip_address(value).version, ipaddress.ip_address(value))))
