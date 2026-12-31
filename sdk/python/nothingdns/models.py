"""Typed models for the NothingDNS management API.

Field names are intentionally identical to the server's JSON field names
(``snake_case``) so that what you read in the API reference is exactly what
you get on the model — no camelCase mapping layer to drift.

Every model provides a ``from_dict`` classmethod that tolerates missing or
extra fields, so a newer server never breaks an older client.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .errors import NothingDNSValidationError


def _d(data: Any) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise NothingDNSValidationError("Expected a JSON object")
    return data


def _l(data: Any) -> List[Any]:
    if data is None:  # Go nil slice
        return []
    if not isinstance(data, list):
        raise NothingDNSValidationError("Expected a JSON array")
    return data


def _strings(data: Any) -> list[str]:
    items = _l(data)
    if not all(isinstance(item, str) for item in items):
        raise NothingDNSValidationError("Expected a string array")
    return list(items)


def _boolean(value: Any) -> bool:
    if isinstance(value, str):
        value = value.lower()
    if value in (True, "true", "1"):
        return True
    if value in (False, "false", "0", None):
        return False
    raise NothingDNSValidationError("Expected a boolean")


def _integer(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, bool) or (isinstance(value, float) and not value.is_integer()):
        raise NothingDNSValidationError("Expected an integer")
    try:
        return int(value)
    except (ValueError, TypeError, OverflowError) as exc:
        raise NothingDNSValidationError("Expected an integer") from exc


def _number(value: Any) -> float:
    if value is None:
        return 0.0
    try:
        number = float(value)
    except (ValueError, TypeError, OverflowError) as exc:
        raise NothingDNSValidationError("Expected a number") from exc
    if isinstance(value, bool) or not math.isfinite(number):
        raise NothingDNSValidationError("Expected a finite number")
    return number


# --------------------------------------------------------------------------
# Health & status
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class HealthResponse:
    """``GET /health``, ``/readyz``, ``/livez``."""

    status: str
    """``healthy`` | ``ready`` | ``alive`` (or ``unhealthy``)."""
    timestamp: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HealthResponse":
        d = _d(data)
        return cls(status=d.get("status", ""), timestamp=d.get("timestamp"))


@dataclass(frozen=True)
class CacheStats:
    """Cache counters, embedded in :class:`StatusResponse` and returned by ``cache.stats``."""

    size: int = 0
    capacity: int = 0
    hits: int = 0
    misses: int = 0
    hit_ratio: float = 0.0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CacheStats":
        d = _d(data)
        return cls(
            size=_integer(d.get("size", 0)),
            capacity=_integer(d.get("capacity", 0)),
            hits=_integer(d.get("hits", 0)),
            misses=_integer(d.get("misses", 0)),
            hit_ratio=_number(d.get("hit_ratio", 0.0)),
        )


@dataclass(frozen=True)
class ClusterSummary:
    """Cluster summary embedded in :class:`StatusResponse`."""

    enabled: bool = False
    node_id: str = ""
    node_count: int = 0
    alive_count: int = 0
    healthy: bool = False

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ClusterSummary":
        d = _d(data)
        return cls(
            enabled=_boolean(d.get("enabled", False)),
            node_id=d.get("node_id", ""),
            node_count=_integer(d.get("node_count", 0)),
            alive_count=_integer(d.get("alive_count", 0)),
            healthy=_boolean(d.get("healthy", False)),
        )


@dataclass(frozen=True)
class StatusResponse:
    """``GET /api/v1/status`` — server status (requires any authenticated user)."""

    status: str = ""
    timestamp: Optional[str] = None
    version: str = ""
    cache: Optional[CacheStats] = None
    """Present for operators and admins only."""
    cluster: Optional[ClusterSummary] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "StatusResponse":
        d = _d(data)
        return cls(
            status=d.get("status", ""),
            timestamp=d.get("timestamp"),
            version=d.get("version", ""),
            cache=CacheStats.from_dict(d["cache"]) if d.get("cache") is not None else None,
            cluster=ClusterSummary.from_dict(d["cluster"])
            if d.get("cluster") is not None
            else None,
        )


@dataclass(frozen=True)
class DNS64Config:
    enabled: bool = False
    prefix: str = ""
    prefix_len: int = 0
    exclude_nets: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DNS64Config":
        d = _d(data)
        return cls(
            enabled=_boolean(d.get("enabled", False)),
            prefix=d.get("prefix", ""),
            prefix_len=_integer(d.get("prefix_len", 0)),
            exclude_nets=_strings(d.get("exclude_nets")),
        )


@dataclass(frozen=True)
class CookieConfig:
    enabled: bool = False
    secret_rotation: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CookieConfig":
        d = _d(data)
        return cls(
            enabled=_boolean(d.get("enabled", False)),
            secret_rotation=d.get("secret_rotation", ""),
        )


@dataclass(frozen=True)
class ServerConfig:
    """``GET /api/v1/server/config`` — server configuration summary."""

    version: str = ""
    listen_port: int = 0
    log_level: str = ""
    dns64: Optional[DNS64Config] = None
    cookie: Optional[CookieConfig] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ServerConfig":
        d = _d(data)
        return cls(
            version=d.get("version", ""),
            listen_port=_integer(d.get("listen_port", 0)),
            log_level=d.get("log_level", ""),
            dns64=DNS64Config.from_dict(d["dns64"]) if d.get("dns64") is not None else None,
            cookie=CookieConfig.from_dict(d["cookie"]) if d.get("cookie") is not None else None,
        )


# --------------------------------------------------------------------------
# Authentication & users
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Session:
    """Login/session result: the bearer token plus who it belongs to."""

    token: str = ""
    username: str = ""
    role: str = ""
    """``admin`` | ``operator`` | ``viewer``."""
    expires: Optional[str] = None
    """RFC 3339 expiry timestamp (absent on bootstrap responses)."""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Session":
        d = _d(data)
        return cls(
            token=d.get("token", ""),
            username=d.get("username", ""),
            role=d.get("role", ""),
            expires=d.get("expires"),
        )


@dataclass(frozen=True)
class User:
    username: str = ""
    role: str = "viewer"
    created_at: Optional[str] = None
    updated_at: Optional[str] = None
    config_defined: bool = False
    """Defined in the server's config file (set by ``list_users``): such an
    account can only be changed there, the API answers 409."""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "User":
        d = _d(data)
        return cls(
            username=d.get("username", ""),
            role=d.get("role", "viewer"),
            created_at=d.get("created_at"),
            updated_at=d.get("updated_at"),
            config_defined=_boolean(d.get("config_defined", False)),
        )


@dataclass(frozen=True)
class Role:
    name: str = ""
    description: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Role":
        d = _d(data)
        return cls(name=d.get("name", ""), description=d.get("description", ""))


# --------------------------------------------------------------------------
# Zones
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class SOA:
    mname: str = ""
    rname: str = ""
    ttl: int = 0
    serial: int = 0
    refresh: int = 0
    retry: int = 0
    expire: int = 0
    minimum: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SOA":
        d = _d(data)
        return cls(
            mname=d.get("mname", ""),
            rname=d.get("rname", ""),
            ttl=_integer(d.get("ttl", 0)),
            serial=_integer(d.get("serial", 0)),
            refresh=_integer(d.get("refresh", 0)),
            retry=_integer(d.get("retry", 0)),
            expire=_integer(d.get("expire", 0)),
            minimum=_integer(d.get("minimum", 0)),
        )


@dataclass(frozen=True)
class Zone:
    """Zone summary — also used for the dashboard zone list."""

    name: str = ""
    serial: int = 0
    records: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Zone":
        d = _d(data)
        return cls(
            name=d.get("name", ""),
            serial=_integer(d.get("serial", 0)),
            records=_integer(d.get("records", 0)),
        )


@dataclass(frozen=True)
class ZoneList:
    zones: List[Zone] = field(default_factory=list)
    total: int = 0
    truncated: bool = False

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ZoneList":
        d = _d(data)
        return cls(
            zones=[Zone.from_dict(z) for z in _l(d.get("zones"))],
            total=_integer(d.get("total", 0)),
            truncated=_boolean(d.get("truncated", False)),
        )


@dataclass(frozen=True)
class ZoneDetail:
    """``GET /api/v1/zones/{zone}``."""

    name: str = ""
    serial: int = 0
    records: int = 0
    soa: Optional[SOA] = None
    nameservers: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ZoneDetail":
        d = _d(data)
        return cls(
            name=d.get("name", ""),
            serial=_integer(d.get("serial", 0)),
            records=_integer(d.get("records", 0)),
            soa=SOA.from_dict(d["soa"]) if d.get("soa") is not None else None,
            nameservers=_strings(d.get("nameservers")),
        )


@dataclass(frozen=True)
class Record:
    name: str = ""
    type: str = ""
    ttl: int = 0
    class_: str = ""
    """DNS class (``IN`` for internet)."""
    data: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Record":
        d = _d(data)
        return cls(
            name=d.get("name", ""),
            type=d.get("type", ""),
            ttl=_integer(d.get("ttl", 0)),
            class_=d.get("class", ""),
            data=d.get("data", ""),
        )


@dataclass(frozen=True)
class RecordList:
    records: List[Record] = field(default_factory=list)
    total: int = 0
    truncated: bool = False

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RecordList":
        d = _d(data)
        return cls(
            records=[Record.from_dict(r) for r in _l(d.get("records"))],
            total=_integer(d.get("total", 0)),
            truncated=_boolean(d.get("truncated", False)),
        )


@dataclass(frozen=True)
class SlaveZone:
    zone: str = ""
    masters: str = ""
    serial: int = 0
    last_transfer: Optional[str] = None
    status: str = ""
    """``pending`` | ``synced``."""
    records: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SlaveZone":
        d = _d(data)
        return cls(
            zone=d.get("zone", ""),
            masters=d.get("masters", ""),
            serial=_integer(d.get("serial", 0)),
            last_transfer=d.get("last_transfer"),
            status=d.get("status", ""),
            records=_integer(d.get("records", 0)),
        )


@dataclass(frozen=True)
class PTRChange:
    """One address of a bulk PTR preview (wire format is camelCase)."""

    ip: str = ""
    """The address."""
    ptrName: str = ""
    """The host name the PTR record points to."""
    aName: str = ""
    """The owner of the A record, with addA."""
    aZone: str = ""
    """The zone that receives the A record, with addA."""
    action: str = ""
    """What the generator would do: add, skip or override."""
    ptrExist: bool = False
    """Whether the address already has a PTR record."""
    aExist: bool = False
    """Whether the A record already exists."""
    oldPtr: str = ""
    """The present target of an existing PTR record."""
    oldA: str = ""
    """The present address of an existing A record."""
    revRecord: str = ""
    """The owner name of the PTR record, relative to the zone."""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PTRChange":
        d = _d(data)
        return cls(
            ip=d.get("ip", ""),
            ptrName=d.get("ptrName", ""),
            aName=d.get("aName", ""),
            aZone=d.get("aZone", ""),
            action=d.get("action", ""),
            ptrExist=_boolean(d.get("ptrExist", False)),
            aExist=_boolean(d.get("aExist", False)),
            oldPtr=d.get("oldPtr", ""),
            oldA=d.get("oldA", ""),
            revRecord=d.get("revRecord", ""),
        )


@dataclass(frozen=True)
class PTRBulkPreview:
    """Result of ``zones.ptr_bulk`` with ``preview=True``."""

    preview: bool = True
    total: int = 0
    willAdd: int = 0
    willAddA: int = 0
    willSkip: int = 0
    willOverride: int = 0
    changes: List[PTRChange] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PTRBulkPreview":
        d = _d(data)
        return cls(
            preview=_boolean(d.get("preview", True)),
            total=_integer(d.get("total", 0)),
            willAdd=_integer(d.get("willAdd", 0)),
            willAddA=_integer(d.get("willAddA", 0)),
            willSkip=_integer(d.get("willSkip", 0)),
            willOverride=_integer(d.get("willOverride", 0)),
            changes=[PTRChange.from_dict(c) for c in _l(d.get("changes"))],
        )


@dataclass(frozen=True)
class PTRBulkResult:
    """Result of ``zones.ptr_bulk`` when records were actually written."""

    added: int = 0
    addedA: int = 0
    exists: int = 0
    existsA: int = 0
    skipped: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PTRBulkResult":
        d = _d(data)
        return cls(
            added=_integer(d.get("added", 0)),
            addedA=_integer(d.get("addedA", 0)),
            exists=_integer(d.get("exists", 0)),
            existsA=_integer(d.get("existsA", 0)),
            skipped=_integer(d.get("skipped", 0)),
        )


@dataclass(frozen=True)
class PTRLookup:
    """Result of ``zones.ptr6_lookup``."""

    ip: str = ""
    ptr: str = ""
    ptrFQDN: str = ""
    target: str = ""
    ttl: int = 0
    found: bool = False

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PTRLookup":
        d = _d(data)
        return cls(
            ip=d.get("ip", ""),
            ptr=d.get("ptr", ""),
            ptrFQDN=d.get("ptrFQDN", ""),
            target=d.get("target", ""),
            ttl=_integer(d.get("ttl", 0)),
            found=_boolean(d.get("found", False)),
        )


# --------------------------------------------------------------------------
# Cache
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class CacheStatsResult(CacheStats):
    """``GET /api/v1/cache/stats`` (same shape as :class:`CacheStats`)."""


# --------------------------------------------------------------------------
# ACL
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ACLRule:
    """One ACL rule. Also the request shape for ``acl.set``."""

    name: str
    networks: List[str]
    action: str
    """``allow`` | ``deny`` | ``redirect``."""
    types: List[str] = field(default_factory=list)
    """Query types this rule applies to; empty means all types."""
    redirect: str = ""
    """Redirect target for ``action='redirect'`` rules (a host name, e.g.
    ``blocked.example.com.``)."""

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "name": self.name,
            "networks": list(self.networks),
            "action": self.action,
        }
        if self.types:
            payload["types"] = list(self.types)
        if self.redirect:
            payload["redirect"] = self.redirect
        return payload

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ACLRule":
        d = _d(data)
        return cls(
            name=d.get("name", ""),
            networks=_strings(d.get("networks")),
            action=d.get("action", ""),
            types=_strings(d.get("types")),
            redirect=d.get("redirect", ""),
        )


@dataclass(frozen=True)
class RecursionAllowList:
    """Clients permitted to use recursive resolution."""

    allow_all: bool = False
    networks: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RecursionAllowList":
        d = _d(data)
        return cls(
            allow_all=_boolean(d.get("allow_all", False)),
            networks=_strings(d.get("networks")),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {"allow_all": self.allow_all, "networks": list(self.networks)}


@dataclass(frozen=True)
class ACLConfig:
    """``GET /api/v1/acl`` — rules plus the recursion allow list."""

    rules: List[ACLRule] = field(default_factory=list)
    allow_recursion: Optional[RecursionAllowList] = None
    persistent: bool = False
    """True when the list is served from ``access_policy.json`` rather than the config file."""
    policy_file: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ACLConfig":
        d = _d(data)
        return cls(
            rules=[ACLRule.from_dict(r) for r in _l(d.get("rules"))],
            allow_recursion=(
                RecursionAllowList.from_dict(d["allow_recursion"])
                if d.get("allow_recursion") is not None
                else None
            ),
            persistent=_boolean(d.get("persistent", False)),
            policy_file=d.get("policy_file", ""),
        )


# --------------------------------------------------------------------------
# Blocklists
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class BlocklistStats:
    enabled: bool = False
    total_rules: int = 0
    files_count: int = 0
    urls_count: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "BlocklistStats":
        d = _d(data)
        return cls(
            enabled=_boolean(d.get("enabled", False)),
            total_rules=_integer(d.get("total_rules", 0)),
            files_count=_integer(d.get("files_count", 0)),
            urls_count=_integer(d.get("urls_count", 0)),
        )


@dataclass(frozen=True)
class BlocklistSource:
    id: str = ""
    type: str = ""
    """``file`` | ``url``."""
    enabled: bool = True
    domains: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "BlocklistSource":
        d = _d(data)
        return cls(
            id=d.get("id", ""),
            type=d.get("type", ""),
            enabled=_boolean(d.get("enabled", True)),
            domains=_integer(d.get("domains", 0)),
        )


# --------------------------------------------------------------------------
# RPZ
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class RPZStats:
    enabled: bool = False
    total_rules: int = 0
    qname_rules: int = 0
    client_ip_rules: int = 0
    resp_ip_rules: int = 0
    files_count: int = 0
    total_matches: int = 0
    total_lookups: int = 0
    last_reload: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RPZStats":
        d = _d(data)
        return cls(
            enabled=_boolean(d.get("enabled", False)),
            total_rules=_integer(d.get("total_rules", 0)),
            qname_rules=_integer(d.get("qname_rules", 0)),
            client_ip_rules=_integer(d.get("client_ip_rules", 0)),
            resp_ip_rules=_integer(d.get("resp_ip_rules", 0)),
            files_count=_integer(d.get("files_count", 0)),
            total_matches=_integer(d.get("total_matches", 0)),
            total_lookups=_integer(d.get("total_lookups", 0)),
            last_reload=d.get("last_reload"),
        )


@dataclass(frozen=True)
class RPZRule:
    pattern: str = ""
    action: str = ""
    trigger: str = ""
    override_data: str = ""
    policy_name: str = ""
    priority: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RPZRule":
        d = _d(data)
        return cls(
            pattern=d.get("pattern", ""),
            action=d.get("action", ""),
            trigger=d.get("trigger", ""),
            override_data=d.get("override_data", ""),
            policy_name=d.get("policy_name", ""),
            priority=_integer(d.get("priority", 0)),
        )


@dataclass(frozen=True)
class RPZRuleList:
    rules: List[RPZRule] = field(default_factory=list)
    total: int = 0
    truncated: bool = False

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RPZRuleList":
        d = _d(data)
        return cls(
            rules=[RPZRule.from_dict(r) for r in _l(d.get("rules"))],
            total=_integer(d.get("total", 0)),
            truncated=_boolean(d.get("truncated", False)),
        )


# --------------------------------------------------------------------------
# DNSSEC
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class DNSSECStatus:
    enabled: bool = False
    require_dnssec: bool = False

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DNSSECStatus":
        d = _d(data)
        return cls(
            enabled=_boolean(d.get("enabled", False)),
            require_dnssec=_boolean(d.get("require_dnssec", False)),
        )


@dataclass(frozen=True)
class DNSSECKey:
    keyTag: int = 0
    algorithm: int = 0
    flags: int = 0
    isKSK: bool = False
    isZSK: bool = False
    zone: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DNSSECKey":
        d = _d(data)
        return cls(
            keyTag=_integer(d.get("keyTag", 0)),
            algorithm=_integer(d.get("algorithm", 0)),
            flags=_integer(d.get("flags", 0)),
            isKSK=_boolean(d.get("isKSK", False)),
            isZSK=_boolean(d.get("isZSK", False)),
            zone=d.get("zone", ""),
        )


@dataclass(frozen=True)
class DNSSECKeyList:
    zones: List[DNSSECKey] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DNSSECKeyList":
        d = _d(data)
        return cls(zones=[DNSSECKey.from_dict(k) for k in _l(d.get("zones"))])


# --------------------------------------------------------------------------
# Upstreams & GeoDNS
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class UpstreamHealth:
    """Per-upstream counters inside the upstream pool."""

    address: str = ""
    healthy: bool = False
    queries: int = 0
    failed: int = 0
    failovers: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "UpstreamHealth":
        d = _d(data)
        return cls(
            address=d.get("address", ""),
            healthy=_boolean(d.get("healthy", False)),
            queries=_integer(d.get("queries", 0)),
            failed=_integer(d.get("failed", 0)),
            failovers=_integer(d.get("failovers", 0)),
        )


@dataclass(frozen=True)
class UpstreamServer:
    address: str = ""
    healthy: bool = False
    latency_ms: float = 0.0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "UpstreamServer":
        d = _d(data)
        return cls(
            address=d.get("address", ""),
            healthy=_boolean(d.get("healthy", False)),
            latency_ms=_number(d.get("latency_ms", 0.0)),
        )


@dataclass(frozen=True)
class Upstreams:
    """``GET /api/v1/upstreams`` — pool counters and server health."""

    upstreams: List[UpstreamHealth] = field(default_factory=list)
    servers: List[UpstreamServer] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Upstreams":
        d = _d(data)
        return cls(
            upstreams=[UpstreamHealth.from_dict(u) for u in _l(d.get("upstreams"))],
            servers=[UpstreamServer.from_dict(s) for s in _l(d.get("servers"))],
        )


@dataclass(frozen=True)
class GeoIPStats:
    enabled: bool = False
    rules: int = 0
    mmdb_loaded: bool = False
    lookups: int = 0
    hits: int = 0
    misses: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GeoIPStats":
        d = _d(data)
        return cls(
            enabled=_boolean(d.get("enabled", False)),
            rules=_integer(d.get("rules", 0)),
            mmdb_loaded=_boolean(d.get("mmdb_loaded", False)),
            lookups=_integer(d.get("lookups", 0)),
            hits=_integer(d.get("hits", 0)),
            misses=_integer(d.get("misses", 0)),
        )


# --------------------------------------------------------------------------
# Cluster
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class GossipStats:
    messages_sent: int = 0
    messages_received: int = 0
    ping_sent: int = 0
    ping_received: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GossipStats":
        d = _d(data)
        return cls(
            messages_sent=_integer(d.get("messages_sent", 0)),
            messages_received=_integer(d.get("messages_received", 0)),
            ping_sent=_integer(d.get("ping_sent", 0)),
            ping_received=_integer(d.get("ping_received", 0)),
        )


@dataclass(frozen=True)
class RaftStats:
    state: str = ""
    term: int = 0
    commit_index: int = 0
    applied_index: int = 0
    is_leader: bool = False
    leader_id: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RaftStats":
        d = _d(data)
        return cls(
            state=d.get("state", ""),
            term=_integer(d.get("term", 0)),
            commit_index=_integer(d.get("commit_index", 0)),
            applied_index=_integer(d.get("applied_index", 0)),
            is_leader=_boolean(d.get("is_leader", False)),
            leader_id=d.get("leader_id", ""),
        )


@dataclass(frozen=True)
class ClusterMetrics:
    queries_total: int = 0
    queries_per_sec: float = 0.0
    cache_hits: int = 0
    cache_misses: int = 0
    cache_hit_rate: float = 0.0
    latency_avg_ms: float = 0.0
    latency_p99_ms: float = 0.0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ClusterMetrics":
        d = _d(data)
        return cls(
            queries_total=_integer(d.get("queries_total", 0)),
            queries_per_sec=_number(d.get("queries_per_sec", 0.0)),
            cache_hits=_integer(d.get("cache_hits", 0)),
            cache_misses=_integer(d.get("cache_misses", 0)),
            cache_hit_rate=_number(d.get("cache_hit_rate", 0.0)),
            latency_avg_ms=_number(d.get("latency_avg_ms", 0.0)),
            latency_p99_ms=_number(d.get("latency_p99_ms", 0.0)),
        )


@dataclass(frozen=True)
class ClusterStatus:
    """``GET /api/v1/cluster/status``."""

    node_id: str = ""
    consensus: str = ""
    node_count: int = 0
    alive_count: int = 0
    healthy: bool = False
    gossip: Optional[GossipStats] = None
    raft: Optional[RaftStats] = None
    metrics: Optional[ClusterMetrics] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ClusterStatus":
        d = _d(data)
        return cls(
            node_id=d.get("node_id", ""),
            consensus=d.get("consensus", ""),
            node_count=_integer(d.get("node_count", 0)),
            alive_count=_integer(d.get("alive_count", 0)),
            healthy=_boolean(d.get("healthy", False)),
            gossip=GossipStats.from_dict(d["gossip"]) if d.get("gossip") is not None else None,
            raft=RaftStats.from_dict(d["raft"]) if d.get("raft") is not None else None,
            metrics=ClusterMetrics.from_dict(d["metrics"])
            if d.get("metrics") is not None
            else None,
        )


@dataclass(frozen=True)
class ClusterNode:
    id: str = ""
    addr: str = ""
    port: int = 0
    state: str = ""
    role: str = ""
    region: str = ""
    zone: str = ""
    weight: int = 0
    http_addr: str = ""
    version: int = 0
    health_score: int = 0
    queries_per_second: float = 0.0
    latency_ms: float = 0.0
    cpu_percent: float = 0.0
    memory_percent: float = 0.0
    active_connections: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ClusterNode":
        d = _d(data)
        return cls(
            id=d.get("id", ""),
            addr=d.get("addr", ""),
            port=_integer(d.get("port", 0)),
            state=d.get("state", ""),
            role=d.get("role", ""),
            region=d.get("region", ""),
            zone=d.get("zone", ""),
            weight=_integer(d.get("weight", 0)),
            http_addr=d.get("http_addr", ""),
            version=_integer(d.get("version", 0)),
            health_score=_integer(d.get("health_score", 0)),
            queries_per_second=_number(d.get("queries_per_second", 0.0)),
            latency_ms=_number(d.get("latency_ms", 0.0)),
            cpu_percent=_number(d.get("cpu_percent", 0.0)),
            memory_percent=_number(d.get("memory_percent", 0.0)),
            active_connections=_integer(d.get("active_connections", 0)),
        )


@dataclass(frozen=True)
class ClusterNodeList:
    nodes: List[ClusterNode] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ClusterNodeList":
        d = _d(data)
        return cls(nodes=[ClusterNode.from_dict(n) for n in _l(d.get("nodes"))])


# --------------------------------------------------------------------------
# Dashboard & metrics
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class DashboardStats:
    """``GET /api/dashboard/stats`` — counters shown on the dashboard landing page."""

    uptime: int = 0
    queriesTotal: int = 0
    queriesPerSec: float = 0.0
    cacheHitRate: float = 0.0
    blockedQueries: int = 0
    activeClients: int = 0
    zoneCount: int = 0
    upstreamLatency: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DashboardStats":
        d = _d(data)
        return cls(
            uptime=_integer(d.get("uptime", 0)),
            queriesTotal=_integer(d.get("queriesTotal", 0)),
            queriesPerSec=_number(d.get("queriesPerSec", 0.0)),
            cacheHitRate=_number(d.get("cacheHitRate", 0.0)),
            blockedQueries=_integer(d.get("blockedQueries", 0)),
            activeClients=_integer(d.get("activeClients", 0)),
            zoneCount=_integer(d.get("zoneCount", 0)),
            upstreamLatency=_integer(d.get("upstreamLatency", 0)),
        )


@dataclass(frozen=True)
class QueryEvent:
    """One live query event from ``/api/dashboard/queries`` (camelCase on the wire)."""

    timestamp: str = ""
    clientIp: str = ""
    countryCode: str = ""
    domain: str = ""
    queryType: str = ""
    responseCode: str = ""
    answers: List[str] = field(default_factory=list)
    duration: int = 0
    cached: bool = False
    blocked: bool = False
    protocol: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "QueryEvent":
        d = _d(data)
        return cls(
            timestamp=d.get("timestamp", ""),
            clientIp=d.get("clientIp", ""),
            countryCode=d.get("countryCode", ""),
            domain=d.get("domain", ""),
            queryType=d.get("queryType", ""),
            responseCode=d.get("responseCode", ""),
            answers=_strings(d.get("answers")),
            duration=_integer(d.get("duration", 0)),
            cached=_boolean(d.get("cached", False)),
            blocked=_boolean(d.get("blocked", False)),
            protocol=d.get("protocol", ""),
        )


@dataclass(frozen=True)
class QueryLogEntry:
    """One row of the paginated query log (``/api/v1/queries``)."""

    timestamp: str = ""
    client_ip: str = ""
    domain: str = ""
    query_type: str = ""
    response_code: str = ""
    answers: List[str] = field(default_factory=list)
    duration_ms: int = 0
    cached: bool = False
    blocked: bool = False
    protocol: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "QueryLogEntry":
        d = _d(data)
        return cls(
            timestamp=d.get("timestamp", ""),
            client_ip=d.get("client_ip", ""),
            domain=d.get("domain", ""),
            query_type=d.get("query_type", ""),
            response_code=d.get("response_code", ""),
            answers=_strings(d.get("answers")),
            duration_ms=_integer(d.get("duration_ms", 0)),
            cached=_boolean(d.get("cached", False)),
            blocked=_boolean(d.get("blocked", False)),
            protocol=d.get("protocol", ""),
        )


@dataclass(frozen=True)
class QueryLogPage:
    """Paginated page of :class:`QueryLogEntry`."""

    queries: List[QueryLogEntry] = field(default_factory=list)
    total: int = 0
    offset: int = 0
    limit: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "QueryLogPage":
        d = _d(data)
        return cls(
            queries=[QueryLogEntry.from_dict(q) for q in _l(d.get("queries"))],
            total=_integer(d.get("total", 0)),
            offset=_integer(d.get("offset", 0)),
            limit=_integer(d.get("limit", 0)),
        )


@dataclass(frozen=True)
class TopDomain:
    domain: str = ""
    count: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TopDomain":
        d = _d(data)
        return cls(domain=d.get("domain", ""), count=_integer(d.get("count", 0)))


@dataclass(frozen=True)
class TopDomains:
    domains: List[TopDomain] = field(default_factory=list)
    limit: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TopDomains":
        d = _d(data)
        return cls(
            domains=[TopDomain.from_dict(x) for x in _l(d.get("domains"))],
            limit=_integer(d.get("limit", 0)),
        )


@dataclass(frozen=True)
class MetricsHistory:
    """Ring buffer of recent metric samples (``/api/v1/metrics/history``)."""

    timestamps: List[int] = field(default_factory=list)
    queries: List[int] = field(default_factory=list)
    cache_hits: List[int] = field(default_factory=list)
    cache_misses: List[int] = field(default_factory=list)
    latency_ms: List[int] = field(default_factory=list)
    count: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "MetricsHistory":
        d = _d(data)
        return cls(
            timestamps=[_integer(t) for t in _l(d.get("timestamps"))],
            queries=[_integer(t) for t in _l(d.get("queries"))],
            cache_hits=[_integer(t) for t in _l(d.get("cache_hits"))],
            cache_misses=[_integer(t) for t in _l(d.get("cache_misses"))],
            latency_ms=[_integer(t) for t in _l(d.get("latency_ms"))],
            count=_integer(d.get("count", 0)),
        )
