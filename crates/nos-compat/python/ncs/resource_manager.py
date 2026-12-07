"""Transactional 1-pass Resource Manager SDK for `ncs` service callbacks (F3).

Provides:
- Synchronous 1-pass resource allocation and lookup functions (`id_request`, `id_read`,
  `ip_request`, `ip_read`) backed by the FASTMAP `AllocationOverlay` over the gRPC bridge.
- Dedicated exception hierarchy deriving from `ncs.error.Error` (`ResourceError`,
  `PoolNotFoundError`, `PoolExhaustedError`, `AllocationConflictError`).
- Compatibility facades `id_allocator` and `ipaddress_allocator` exposing the public
  interoperability function signatures (`id_request`, `id_read`, `net_request`, `net_read`)
  without requiring reactive `re-deploy` loops.
"""

from ncs import _pont
from ncs import error as _error
from ncs._proto import pont_python_pb2 as _pb

__all__ = [
    "AllocationConflictError",
    "PoolExhaustedError",
    "PoolNotFoundError",
    "ResourceError",
    "id_allocator",
    "id_read",
    "id_request",
    "ip_read",
    "ip_request",
    "ipaddress_allocator",
]

_UINT64_MAX = (1 << 64) - 1


class ResourceError(_error.Error):
    """Base exception raised by transactional Resource Manager operations."""

    def __init__(self, message="resource manager error", confd_errno=_error.ERR_RESOURCE_DENIED, code=1):
        super().__init__(message, confd_errno=confd_errno, code=code)


class PoolNotFoundError(ResourceError):
    """Raised when the requested ID or IP resource pool is not configured."""

    def __init__(self, message="resource pool not found"):
        super().__init__(message, confd_errno=_error.ERR_NOEXISTS, code=1)


class PoolExhaustedError(ResourceError):
    """Raised when a resource pool has no free integer or CIDR block satisfying the request."""

    def __init__(self, message="resource pool exhausted"):
        super().__init__(message, confd_errno=_error.ERR_RESOURCE_DENIED, code=9)


class AllocationConflictError(ResourceError):
    """Raised when an allocation key belongs to another service or a requested value is already taken."""

    def __init__(self, message="resource allocation conflict"):
        super().__init__(message, confd_errno=_error.ERR_INUSE, code=2)


def _is_strict_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_non_empty_str(value, field_name):
    if not isinstance(value, str):
        raise TypeError("resource_manager: %s must be a string" % field_name)
    if not value:
        raise ValueError("resource_manager: %s must not be empty" % field_name)
    return value


def _resolve_th(ctx):
    """Resolves a transaction handle from a `maagic.Node`, `Transaction`, `TransCtx`, `int`, or `None`."""
    if ctx is None:
        th = getattr(_pont._transaction, "value", 0)
        if not _is_strict_int(th) or th <= 0:
            raise ValueError("resource_manager: no active transaction handle")
        return th

    if _is_strict_int(ctx):
        if ctx <= 0:
            raise ValueError("resource_manager: transaction handle must be positive")
        return ctx

    if isinstance(ctx, bool):
        raise TypeError("resource_manager: transaction context cannot be a boolean")

    from ncs.maagic import BackendError, Node, get_trans

    if isinstance(ctx, Node):
        try:
            trans = get_trans(ctx)
        except BackendError as exc:
            raise ValueError("resource_manager: maagic node has no transaction") from exc
        th = getattr(trans, "th", 0)
        if not _is_strict_int(th) or th <= 0:
            raise ValueError("resource_manager: maagic node has no valid transaction handle")
        return th

    if hasattr(ctx, "th"):
        th = getattr(ctx, "th")
        if not _is_strict_int(th):
            raise TypeError("resource_manager: context.th must be an integer")
        if th <= 0:
            raise ValueError("resource_manager: context.th must be positive")
        return th

    raise TypeError(
        "resource_manager: context must be a maagic Node, Transaction, TransCtx, int, or None"
    )


def id_request(ctx, pool, allocation_id, requested_id=None):
    """Allocates (or returns idempotently) a `uint64` integer from `pool` for `allocation_id`."""
    th = _resolve_th(ctx)
    pool_name = _validate_non_empty_str(pool, "pool")
    alloc_key = _validate_non_empty_str(allocation_id, "allocation_id")

    has_requested = False
    req_val = 0
    if requested_id is not None:
        if not _is_strict_int(requested_id):
            raise TypeError("resource_manager: requested_id must be an integer or None")
        if requested_id < 0 or requested_id > _UINT64_MAX:
            raise ValueError("resource_manager: requested_id must be between 0 and 2^64 - 1")
        has_requested = True
        req_val = requested_id

    client = _pont.client()
    request = _pb.AllocateIdDemande(
        context=client.context(th),
        pool=pool_name,
        allocation_id=alloc_key,
        has_requested_id=has_requested,
        requested_id=req_val,
    )
    response = client.call("AllocateId", request)
    return int(response.value)


def id_read(ctx, pool, allocation_id=None):
    """Reads an existing integer allocation from `pool`, returning `int` or `None` if unallocated.

    Supports both `id_read(ctx, pool, allocation_id)` and `id_read(pool, allocation_id)` (using the
    current thread's active transaction).
    """
    if allocation_id is None and isinstance(ctx, str):
        th = _resolve_th(None)
        pool_name = _validate_non_empty_str(ctx, "pool")
        alloc_key = _validate_non_empty_str(pool, "allocation_id")
    else:
        th = _resolve_th(ctx)
        pool_name = _validate_non_empty_str(pool, "pool")
        alloc_key = _validate_non_empty_str(allocation_id, "allocation_id")

    client = _pont.client()
    request = _pb.ReadIdAllocationDemande(
        context=client.context(th),
        pool=pool_name,
        allocation_id=alloc_key,
    )
    response = client.call("ReadIdAllocation", request)
    if not response.present:
        return None
    return int(response.value)


def ip_request(ctx, pool, allocation_id, prefix_len, requested_prefix=None):
    """Allocates (or returns idempotently) a CIDR prefix of length `prefix_len` from `pool`."""
    th = _resolve_th(ctx)
    pool_name = _validate_non_empty_str(pool, "pool")
    alloc_key = _validate_non_empty_str(allocation_id, "allocation_id")

    if not _is_strict_int(prefix_len):
        raise TypeError("resource_manager: prefix_len must be an integer")
    if prefix_len < 0 or prefix_len > 128:
        raise ValueError("resource_manager: prefix_len must be between 0 and 128")

    req_prefix = ""
    if requested_prefix is not None:
        req_prefix = _validate_non_empty_str(requested_prefix, "requested_prefix")

    client = _pont.client()
    request = _pb.AllocateIpDemande(
        context=client.context(th),
        pool=pool_name,
        allocation_id=alloc_key,
        prefix_len=prefix_len,
        requested_prefix=req_prefix,
    )
    response = client.call("AllocateIp", request)
    return str(response.prefix)


def ip_read(ctx, pool, allocation_id=None):
    """Reads an existing CIDR prefix allocation from `pool`, returning `str` or `None` if unallocated.

    Supports both `ip_read(ctx, pool, allocation_id)` and `ip_read(pool, allocation_id)` (using the
    current thread's active transaction).
    """
    if allocation_id is None and isinstance(ctx, str):
        th = _resolve_th(None)
        pool_name = _validate_non_empty_str(ctx, "pool")
        alloc_key = _validate_non_empty_str(pool, "allocation_id")
    else:
        th = _resolve_th(ctx)
        pool_name = _validate_non_empty_str(pool, "pool")
        alloc_key = _validate_non_empty_str(allocation_id, "allocation_id")

    client = _pont.client()
    request = _pb.ReadIpAllocationDemande(
        context=client.context(th),
        pool=pool_name,
        allocation_id=alloc_key,
    )
    response = client.call("ReadIpAllocation", request)
    if not response.present:
        return None
    return str(response.prefix)


class _IdAllocatorFacade(object):
    """Compatibility facade matching `resource_manager.id_allocator` signatures in 1 synchronous pass."""

    @staticmethod
    def id_request(
        service,
        svc_xpath,
        username,
        pool_name,
        allocation_name,
        sync,
        requested_id=-1,
        alloc_sync_also=False,
    ):
        """Allocates an integer ID synchronously during `cb_create` (`requested_id=-1` selects automatic)."""
        if not isinstance(svc_xpath, str):
            raise TypeError("id_allocator.id_request: svc_xpath must be a string")
        if not isinstance(username, str):
            raise TypeError("id_allocator.id_request: username must be a string")
        if not isinstance(sync, bool):
            raise TypeError("id_allocator.id_request: sync must be a boolean")
        if not isinstance(alloc_sync_also, bool):
            raise TypeError("id_allocator.id_request: alloc_sync_also must be a boolean")
        effective_requested = None
        if requested_id is not None:
            if not _is_strict_int(requested_id):
                raise TypeError("id_allocator.id_request: requested_id must be an integer or None")
            if requested_id != -1:
                effective_requested = requested_id
        return id_request(service, pool_name, allocation_name, requested_id=effective_requested)

    @staticmethod
    def id_read(username, root, pool_name, allocation_name):
        """Reads an integer allocation (`int` or `None`) synchronously in the transaction of `root`."""
        if not isinstance(username, str):
            raise TypeError("id_allocator.id_read: username must be a string")
        return id_read(root, pool_name, allocation_name)


class _IpAddressAllocatorFacade(object):
    """Compatibility facade matching `resource_manager.ipaddress_allocator` signatures in 1 pass."""

    @staticmethod
    def net_request(
        service,
        svc_xpath,
        username,
        pool_name,
        allocation_name,
        cidrmask,
        invert=False,
        requested_subnet=None,
    ):
        """Allocates a CIDR prefix synchronously during `cb_create`."""
        if not isinstance(svc_xpath, str):
            raise TypeError("ipaddress_allocator.net_request: svc_xpath must be a string")
        if not isinstance(username, str):
            raise TypeError("ipaddress_allocator.net_request: username must be a string")
        if not isinstance(invert, bool):
            raise TypeError("ipaddress_allocator.net_request: invert must be a boolean")
        return ip_request(
            service,
            pool_name,
            allocation_name,
            cidrmask,
            requested_prefix=requested_subnet,
        )

    @staticmethod
    def net_read(username, root, pool_name, allocation_name):
        """Reads a CIDR prefix allocation (`str` or `None`) synchronously in the transaction of `root`."""
        if not isinstance(username, str):
            raise TypeError("ipaddress_allocator.net_read: username must be a string")
        return ip_read(root, pool_name, allocation_name)


id_allocator = _IdAllocatorFacade()
ipaddress_allocator = _IpAddressAllocatorFacade()
