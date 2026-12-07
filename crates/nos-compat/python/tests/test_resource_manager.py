"""Comprehensive branch-coverage and mutation-killing tests for `ncs.resource_manager` (WP-F3-5)."""

import types

import pytest

import ncs
import ncs._pont as _pont
import ncs.dp as dp
import ncs.error as ncs_error
import ncs.maagic as maagic
import ncs.maapi as maapi
import ncs.resource_manager as rm
from ncs._proto import pont_python_pb2 as pb


def _attach_rm_handlers(fake_server):
    """Attaches stateful ID and IP pool handlers onto the `FauxServeur` gRPC bridge fixture."""
    id_pools = {
        "vlans": {"range": (100, 102), "allocs": {}},
        "u64-bounds": {"range": (0, (1 << 64) - 1), "allocs": {}},
    }
    ip_pools = {
        "p2p-v4": {"candidates": ["10.100.0.0/30", "10.100.0.4/30"], "allocs": {}},
        "wan-v6": {"candidates": ["2001:db8::/64", "::/0", "::1/128"], "allocs": {}},
    }

    def _err(resp, code, cls, msg):
        resp.error.code = code
        resp.error.class_name = cls
        resp.error.message = msg
        return resp

    def rpc_AllocateId(request, _context):
        resp = pb.AllocateIdReponse()
        if request.context.transaction <= 0:
            return _err(resp, pb.CODE_ERREUR_DATA, "ResourceError", "missing transaction")
        pool = id_pools.get(request.pool)
        if pool is None:
            return _err(resp, pb.CODE_ERREUR_DATA, "PoolNotFoundError", f"unknown pool {request.pool}")
        allocs = pool["allocs"]
        if request.allocation_id in allocs:
            val, tx = allocs[request.allocation_id]
            if tx != request.context.transaction:
                return _err(
                    resp,
                    pb.CODE_ERREUR_CONFLICT,
                    "AllocationConflictError",
                    "owner mismatch",
                )
            resp.value = val
            return resp
        lo, hi = pool["range"]
        used = {v for v, _ in allocs.values()}
        if request.has_requested_id:
            req = request.requested_id
            if req < lo or req > hi:
                return _err(resp, pb.CODE_ERREUR_DATA, "ResourceError", "out of range")
            if req in used:
                return _err(
                    resp,
                    pb.CODE_ERREUR_CONFLICT,
                    "AllocationConflictError",
                    "already allocated",
                )
            allocs[request.allocation_id] = (req, request.context.transaction)
            resp.value = req
            return resp
        chosen = None
        cand = lo
        while cand <= hi:
            if cand not in used:
                chosen = cand
                break
            cand += 1
        if chosen is None:
            return _err(
                resp,
                pb.CODE_ERREUR_RESOURCE_EXHAUSTED,
                "PoolExhaustedError",
                f"pool {request.pool} exhausted",
            )
        allocs[request.allocation_id] = (chosen, request.context.transaction)
        resp.value = chosen
        return resp

    def rpc_ReadIdAllocation(request, _context):
        resp = pb.ReadIdAllocationReponse()
        pool = id_pools.get(request.pool)
        if pool is None:
            return _err(resp, pb.CODE_ERREUR_DATA, "PoolNotFoundError", f"unknown pool {request.pool}")
        entry = pool["allocs"].get(request.allocation_id)
        if entry is None:
            resp.present = False
            resp.value = 0
        else:
            resp.present = True
            resp.value = entry[0]
        return resp

    def rpc_AllocateIp(request, _context):
        resp = pb.AllocateIpReponse()
        pool = ip_pools.get(request.pool)
        if pool is None:
            return _err(resp, pb.CODE_ERREUR_DATA, "PoolNotFoundError", f"unknown pool {request.pool}")
        allocs = pool["allocs"]
        if request.allocation_id in allocs:
            prefix, tx = allocs[request.allocation_id]
            if tx != request.context.transaction:
                return _err(
                    resp,
                    pb.CODE_ERREUR_CONFLICT,
                    "AllocationConflictError",
                    "owner mismatch",
                )
            resp.prefix = prefix
            return resp
        used = {p for p, _ in allocs.values()}
        if request.requested_prefix:
            if request.requested_prefix in used:
                return _err(
                    resp,
                    pb.CODE_ERREUR_CONFLICT,
                    "AllocationConflictError",
                    "prefix already allocated",
                )
            if not request.requested_prefix.endswith(f"/{request.prefix_len}"):
                return _err(resp, pb.CODE_ERREUR_DATA, "ResourceError", "prefix length mismatch")
            allocs[request.allocation_id] = (request.requested_prefix, request.context.transaction)
            resp.prefix = request.requested_prefix
            return resp
        for cand in pool["candidates"]:
            if cand not in used and cand.endswith(f"/{request.prefix_len}"):
                allocs[request.allocation_id] = (cand, request.context.transaction)
                resp.prefix = cand
                return resp
        return _err(
            resp,
            pb.CODE_ERREUR_RESOURCE_EXHAUSTED,
            "PoolExhaustedError",
            f"pool {request.pool} exhausted",
        )

    def rpc_ReadIpAllocation(request, _context):
        resp = pb.ReadIpAllocationReponse()
        pool = ip_pools.get(request.pool)
        if pool is None:
            return _err(resp, pb.CODE_ERREUR_DATA, "PoolNotFoundError", f"unknown pool {request.pool}")
        entry = pool["allocs"].get(request.allocation_id)
        if entry is None:
            resp.present = False
            resp.prefix = ""
        else:
            resp.present = True
            resp.prefix = entry[0]
        return resp

    fake_server._rpc_AllocateId = rpc_AllocateId
    fake_server._rpc_ReadIdAllocation = rpc_ReadIdAllocation
    fake_server._rpc_AllocateIp = rpc_AllocateIp
    fake_server._rpc_ReadIpAllocation = rpc_ReadIpAllocation
    return id_pools, ip_pools


def test_top_level_export_and_exception_hierarchy():
    assert hasattr(ncs, "resource_manager")
    assert ncs.resource_manager is rm
    assert set(rm.__all__) == {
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
    }
    assert _pont.ErreurPont.CODE_RESOURCE_EXHAUSTED == 9

    base = rm.ResourceError()
    assert isinstance(base, ncs_error.Error)
    assert str(base) == "resource manager error"
    assert base.confd_errno == ncs_error.ERR_RESOURCE_DENIED
    assert base.code == 1

    custom = rm.ResourceError("bad range", confd_errno=ncs_error.ERR_BADTYPE, code=7)
    assert str(custom) == "bad range"
    assert custom.confd_errno == ncs_error.ERR_BADTYPE
    assert custom.code == 7

    nf = rm.PoolNotFoundError()
    assert isinstance(nf, rm.ResourceError)
    assert str(nf) == "resource pool not found"
    assert nf.confd_errno == ncs_error.ERR_NOEXISTS
    assert nf.code == 1

    ex = rm.PoolExhaustedError()
    assert isinstance(ex, rm.ResourceError)
    assert str(ex) == "resource pool exhausted"
    assert ex.confd_errno == ncs_error.ERR_RESOURCE_DENIED
    assert ex.code == 9

    cf = rm.AllocationConflictError()
    assert isinstance(cf, rm.ResourceError)
    assert str(cf) == "resource allocation conflict"
    assert cf.confd_errno == ncs_error.ERR_INUSE
    assert cf.code == 2


def test_pont_convert_error_maps_all_resource_manager_errors():
    e_ex_by_cls = _pont.convert_error(
        _pont.ErreurPont(code=1, class_name="PoolExhaustedError", message="full")
    )
    assert type(e_ex_by_cls) is rm.PoolExhaustedError
    assert str(e_ex_by_cls) == "full"

    e_ex_by_code = _pont.convert_error(_pont.ErreurPont(code=9, class_name="", message="no ids"))
    assert type(e_ex_by_code) is rm.PoolExhaustedError
    assert str(e_ex_by_code) == "no ids"

    e_nf = _pont.convert_error(
        _pont.ErreurPont(code=1, class_name="PoolNotFoundError", message="missing pool")
    )
    assert type(e_nf) is rm.PoolNotFoundError
    assert str(e_nf) == "missing pool"

    e_cf = _pont.convert_error(
        _pont.ErreurPont(code=2, class_name="AllocationConflictError", message="owned by vpn-a")
    )
    assert type(e_cf) is rm.AllocationConflictError
    assert str(e_cf) == "owned by vpn-a"

    e_rm = _pont.convert_error(
        _pont.ErreurPont(code=1, class_name="ResourceError", message="bad cidr")
    )
    assert type(e_rm) is rm.ResourceError
    assert str(e_rm) == "bad cidr"

    # Standard code=2 without AllocationConflictError still produces maapi.ConflictError.
    e_tx_conflict = _pont.convert_error(
        _pont.ErreurPont(code=2, class_name="Conflict", message="stale tx")
    )
    assert type(e_tx_conflict) is maapi.ConflictError


def test_context_resolution_across_all_handle_kinds(bridge_environment):
    fake = bridge_environment
    fake._model = {
        "/": {
            "name": "",
            "namespace": "",
            "kind": "autre",
            "children": ["ex:vpn"],
        },
        "/ex:vpn": {
            "name": "vpn",
            "namespace": "urn:ex",
            "kind": "conteneur",
            "children": [],
        },
    }
    _attach_rm_handlers(fake)

    # 1. Integer transaction handle (positive vs 0 / negative / bool).
    assert rm._resolve_th(1) == 1
    assert rm._resolve_th(42) == 42
    with pytest.raises(ValueError, match=r"^resource_manager: transaction handle must be positive$"):
        rm._resolve_th(0)
    with pytest.raises(ValueError, match=r"^resource_manager: transaction handle must be positive$"):
        rm._resolve_th(-5)
    with pytest.raises(TypeError, match=r"^resource_manager: transaction context cannot be a boolean$"):
        rm._resolve_th(True)
    with pytest.raises(TypeError, match=r"^resource_manager: transaction context cannot be a boolean$"):
        rm._resolve_th(False)

    # 2. Active thread-local transaction (`ctx=None`).
    _pont.set_transaction(None)
    with pytest.raises(ValueError, match=r"^resource_manager: no active transaction handle$"):
        rm._resolve_th(None)
    _pont._transaction.value = True
    with pytest.raises(ValueError, match=r"^resource_manager: no active transaction handle$"):
        rm._resolve_th(None)
    _pont.set_transaction(77)
    try:
        assert rm._resolve_th(None) == 77
    finally:
        _pont.set_transaction(None)

    # 3. `TransCtx`, `Transaction`, custom `.th` object, and `maagic.Node`!
    tctx = dp.TransCtx(th=15, vm=fake.vm)
    assert rm._resolve_th(tctx) == 15

    with pytest.raises(ValueError, match=r"^resource_manager: context\.th must be positive$"):
        rm._resolve_th(dp.TransCtx(th=0, vm=fake.vm))
    with pytest.raises(ValueError, match=r"^resource_manager: context\.th must be positive$"):
        rm._resolve_th(types.SimpleNamespace(th=-1))
    with pytest.raises(TypeError, match=r"^resource_manager: context\.th must be an integer$"):
        rm._resolve_th(types.SimpleNamespace(th="15"))
    with pytest.raises(TypeError, match=r"^resource_manager: context\.th must be an integer$"):
        rm._resolve_th(types.SimpleNamespace(th=True))
    with pytest.raises(
        TypeError,
        match=r"^resource_manager: context must be a maagic Node, Transaction, TransCtx, int, or None$",
    ):
        rm._resolve_th(object())

    with maapi.Maapi() as m:
        m.start_user_session("admin", "system")
        with m.start_write_trans() as trans:
            assert rm._resolve_th(trans) == trans.th
            root = maagic.get_root(trans)
            assert rm._resolve_th(root) == trans.th
            vpn_node = root.vpn
            assert rm._resolve_th(vpn_node) == trans.th

            # Allocate directly through the `maagic.Node`, `Transaction`, and `TransCtx`!
            v1 = rm.id_request(vpn_node, "vlans", "k1")
            assert v1 == 100
            assert type(v1) is int
            assert rm.id_request(trans, "vlans", "k1") == 100
            assert rm.id_request(dp.TransCtx(th=trans.th), "vlans", "k1") == 100

    # `maagic.Node` with missing/invalid transaction handle is rejected cleanly.
    orphan = object.__new__(maagic.Node)
    object.__setattr__(orphan, "_backend", None)
    with pytest.raises(ValueError, match=r"^resource_manager: maagic node has no transaction$"):
        rm._resolve_th(orphan)

    dummy_maapi = maapi.Maapi()
    bad_trans_node = object.__new__(maagic.Node)
    object.__setattr__(bad_trans_node, "_backend", maapi.Transaction(dummy_maapi, th=0))
    with pytest.raises(
        ValueError, match=r"^resource_manager: maagic node has no valid transaction handle$"
    ):
        rm._resolve_th(bad_trans_node)

    bool_trans_node = object.__new__(maagic.Node)
    object.__setattr__(bool_trans_node, "_backend", maapi.Transaction(dummy_maapi, th=True))
    with pytest.raises(
        ValueError, match=r"^resource_manager: maagic node has no valid transaction handle$"
    ):
        rm._resolve_th(bool_trans_node)


def test_id_request_and_id_read_validation_bounds_and_errors(bridge_environment):
    fake = bridge_environment
    _attach_rm_handlers(fake)

    # Validation of pool, allocation_id, and requested_id.
    for bad_str in (None, 123, ["vlans"]):
        with pytest.raises(TypeError, match=r"^resource_manager: pool must be a string$"):
            rm.id_request(1, bad_str, "k1")
        with pytest.raises(TypeError, match=r"^resource_manager: allocation_id must be a string$"):
            rm.id_request(1, "vlans", bad_str)
    with pytest.raises(ValueError, match=r"^resource_manager: pool must not be empty$"):
        rm.id_request(1, "", "k1")
    with pytest.raises(ValueError, match=r"^resource_manager: allocation_id must not be empty$"):
        rm.id_request(1, "vlans", "")

    for bad_req_type in (True, False, "100", 1.5):
        with pytest.raises(
            TypeError, match=r"^resource_manager: requested_id must be an integer or None$"
        ):
            rm.id_request(1, "vlans", "k1", requested_id=bad_req_type)
    with pytest.raises(
        ValueError, match=r"^resource_manager: requested_id must be between 0 and 2\^64 - 1$"
    ):
        rm.id_request(1, "vlans", "k1", requested_id=-1)
    with pytest.raises(
        ValueError, match=r"^resource_manager: requested_id must be between 0 and 2\^64 - 1$"
    ):
        rm.id_request(1, "vlans", "k1", requested_id=1 << 64)

    # Exact uint64 boundary values: 0 and 2^64 - 1!
    assert rm.id_request(1, "u64-bounds", "min-id", requested_id=0) == 0
    last_call = fake.appels[-1]
    assert last_call[0] == "AllocateId"
    assert last_call[1]["has_requested_id"] is True
    assert last_call[1]["requested_id"] == 0

    u64_max = (1 << 64) - 1
    assert rm.id_request(1, "u64-bounds", "max-id", requested_id=u64_max) == u64_max

    # Auto allocation (`requested_id=None` -> `has_requested_id=False`).
    assert rm.id_read(1, "vlans", "a1") is None
    v_a1 = rm.id_request(1, "vlans", "a1")
    assert v_a1 == 100
    assert fake.appels[-1][1]["has_requested_id"] is False
    assert fake.appels[-1][1]["requested_id"] == 0

    # Explicit requested_id + 3-arg and 2-arg `id_read`.
    assert rm.id_request(1, "vlans", "a2", requested_id=102) == 102
    assert rm.id_read(1, "vlans", "a1") == 100
    assert rm.id_read(1, "vlans", "a2") == 102

    _pont.set_transaction(1)
    try:
        assert rm.id_read("vlans", "a2") == 102
        assert rm.id_read("vlans", "missing-key") is None
        with pytest.raises(ValueError, match=r"^resource_manager: pool must not be empty$"):
            rm.id_read("", "a2")
        with pytest.raises(ValueError, match=r"^resource_manager: allocation_id must not be empty$"):
            rm.id_read("vlans", "")
        with pytest.raises(TypeError, match=r"^resource_manager: allocation_id must be a string$"):
            rm.id_read("vlans", 99)
    finally:
        _pont.set_transaction(None)

    # Conflict (requested ID already taken & owner mismatch from tx=2), Exhaustion, NotFound.
    with pytest.raises(rm.AllocationConflictError):
        rm.id_request(1, "vlans", "a-dup", requested_id=102)
    with pytest.raises(rm.AllocationConflictError):
        rm.id_request(2, "vlans", "a1")

    assert rm.id_request(1, "vlans", "a3") == 101
    with pytest.raises(rm.PoolExhaustedError):
        rm.id_request(1, "vlans", "a4")

    with pytest.raises(rm.PoolNotFoundError):
        rm.id_request(1, "unknown-pool", "x")
    with pytest.raises(rm.PoolNotFoundError):
        rm.id_read(1, "unknown-pool", "x")
    with pytest.raises(rm.ResourceError):
        rm.id_request(1, "vlans", "out-of-bounds", requested_id=999)


def test_ip_request_and_ip_read_validation_bounds_and_errors(bridge_environment):
    fake = bridge_environment
    _attach_rm_handlers(fake)

    # Validation of pool, allocation_id, prefix_len, and requested_prefix.
    with pytest.raises(TypeError, match=r"^resource_manager: pool must be a string$"):
        rm.ip_request(1, 123, "net1", 30)
    with pytest.raises(ValueError, match=r"^resource_manager: pool must not be empty$"):
        rm.ip_request(1, "", "net1", 30)
    with pytest.raises(ValueError, match=r"^resource_manager: allocation_id must not be empty$"):
        rm.ip_request(1, "p2p-v4", "", 30)

    for bad_plen in (True, False, "30", None, 30.0):
        with pytest.raises(TypeError, match=r"^resource_manager: prefix_len must be an integer$"):
            rm.ip_request(1, "p2p-v4", "net1", bad_plen)
    with pytest.raises(ValueError, match=r"^resource_manager: prefix_len must be between 0 and 128$"):
        rm.ip_request(1, "p2p-v4", "net1", -1)
    with pytest.raises(ValueError, match=r"^resource_manager: prefix_len must be between 0 and 128$"):
        rm.ip_request(1, "p2p-v4", "net1", 129)

    with pytest.raises(TypeError, match=r"^resource_manager: requested_prefix must be a string$"):
        rm.ip_request(1, "p2p-v4", "net1", 30, requested_prefix=123)
    with pytest.raises(ValueError, match=r"^resource_manager: requested_prefix must not be empty$"):
        rm.ip_request(1, "p2p-v4", "net1", 30, requested_prefix="")

    # Exact prefix_len boundary values: 0 and 128!
    assert rm.ip_request(1, "wan-v6", "default-route", 0) == "::/0"
    assert rm.ip_request(1, "wan-v6", "loopback-128", 128) == "::1/128"

    # Normal IPv4 allocations, requested_prefix, and 3-arg / 2-arg `ip_read`.
    assert rm.ip_read(1, "p2p-v4", "site-1") is None
    p1 = rm.ip_request(1, "p2p-v4", "site-1", 30, requested_prefix="10.100.0.4/30")
    assert p1 == "10.100.0.4/30"
    assert type(p1) is str
    assert fake.appels[-1][1]["requested_prefix"] == "10.100.0.4/30"

    p2 = rm.ip_request(1, "p2p-v4", "site-2", 30)
    assert p2 == "10.100.0.0/30"
    assert fake.appels[-1][1]["requested_prefix"] == ""

    assert rm.ip_read(1, "p2p-v4", "site-1") == "10.100.0.4/30"
    _pont.set_transaction(1)
    try:
        assert rm.ip_read("p2p-v4", "site-2") == "10.100.0.0/30"
        assert rm.ip_read("p2p-v4", "unallocated") is None
        with pytest.raises(ValueError, match=r"^resource_manager: pool must not be empty$"):
            rm.ip_read("", "site-2")
        with pytest.raises(ValueError, match=r"^resource_manager: allocation_id must not be empty$"):
            rm.ip_read("p2p-v4", "")
    finally:
        _pont.set_transaction(None)

    # Exhausted, Conflict, NotFound, and ResourceError.
    with pytest.raises(rm.PoolExhaustedError):
        rm.ip_request(1, "p2p-v4", "site-3", 30)
    with pytest.raises(rm.AllocationConflictError):
        rm.ip_request(2, "p2p-v4", "site-1", 30)
    with pytest.raises(rm.PoolNotFoundError):
        rm.ip_request(1, "no-ip-pool", "x", 30)
    with pytest.raises(rm.PoolNotFoundError):
        rm.ip_read(1, "no-ip-pool", "x")
    with pytest.raises(rm.ResourceError):
        rm.ip_request(1, "wan-v6", "bad-mask", 64, requested_prefix="2001:db8::/48")


def test_nso_compatibility_facades_id_allocator_and_ipaddress_allocator(bridge_environment):
    fake = bridge_environment
    _attach_rm_handlers(fake)
    tctx = dp.TransCtx(th=10, vm=fake.vm)

    # 1. `id_allocator.id_request` default `requested_id=-1` -> automatic (`has_requested_id=False`).
    v_auto = rm.id_allocator.id_request(
        tctx,
        "/l3vpn:vpn[name='acme']",
        "admin",
        "vlans",
        "compat-v1",
        False,
    )
    assert v_auto == 100
    assert fake.appels[-1][1]["has_requested_id"] is False

    # `requested_id=None` -> automatic; `requested_id=0` -> explicit 0 (`has_requested_id=True`)!
    v_none = rm.id_allocator.id_request(
        tctx,
        "/l3vpn:vpn[name='acme']",
        "admin",
        "vlans",
        "compat-v2",
        True,
        requested_id=None,
        alloc_sync_also=True,
    )
    assert v_none == 101
    assert fake.appels[-1][1]["has_requested_id"] is False

    v_zero = rm.id_allocator.id_request(
        tctx,
        "/l3vpn:vpn[name='acme']",
        "admin",
        "u64-bounds",
        "compat-zero",
        False,
        requested_id=0,
    )
    assert v_zero == 0
    assert fake.appels[-1][1]["has_requested_id"] is True
    assert fake.appels[-1][1]["requested_id"] == 0

    assert rm.id_allocator.id_read("admin", tctx, "vlans", "compat-v1") == 100
    assert rm.id_allocator.id_read("admin", tctx, "vlans", "compat-missing") is None

    # Facade argument validation on `id_allocator`.
    with pytest.raises(TypeError, match=r"^id_allocator\.id_request: svc_xpath must be a string$"):
        rm.id_allocator.id_request(tctx, 123, "admin", "vlans", "k", False)
    with pytest.raises(TypeError, match=r"^id_allocator\.id_request: username must be a string$"):
        rm.id_allocator.id_request(tctx, "/vpn", 123, "vlans", "k", False)
    with pytest.raises(TypeError, match=r"^id_allocator\.id_request: sync must be a boolean$"):
        rm.id_allocator.id_request(tctx, "/vpn", "admin", "vlans", "k", 0)
    with pytest.raises(
        TypeError, match=r"^id_allocator\.id_request: alloc_sync_also must be a boolean$"
    ):
        rm.id_allocator.id_request(
            tctx, "/vpn", "admin", "vlans", "k", False, alloc_sync_also=1
        )
    with pytest.raises(
        TypeError, match=r"^id_allocator\.id_request: requested_id must be an integer or None$"
    ):
        rm.id_allocator.id_request(
            tctx, "/vpn", "admin", "vlans", "k", False, requested_id=True
        )
    with pytest.raises(
        ValueError, match=r"^resource_manager: requested_id must be between 0 and 2\^64 - 1$"
    ):
        rm.id_allocator.id_request(
            tctx, "/vpn", "admin", "vlans", "k", False, requested_id=-2
        )
    with pytest.raises(TypeError, match=r"^id_allocator\.id_read: username must be a string$"):
        rm.id_allocator.id_read(123, tctx, "vlans", "compat-v1")

    # 2. `ipaddress_allocator.net_request` and `net_read`.
    net1 = rm.ipaddress_allocator.net_request(
        tctx,
        "/l3vpn:vpn[name='acme']",
        "admin",
        "p2p-v4",
        "compat-net1",
        30,
        invert=False,
        requested_subnet="10.100.0.4/30",
    )
    assert net1 == "10.100.0.4/30"

    net2 = rm.ipaddress_allocator.net_request(
        tctx,
        "/l3vpn:vpn[name='acme']",
        "admin",
        "p2p-v4",
        "compat-net2",
        30,
    )
    assert net2 == "10.100.0.0/30"

    assert rm.ipaddress_allocator.net_read("admin", tctx, "p2p-v4", "compat-net1") == "10.100.0.4/30"
    assert rm.ipaddress_allocator.net_read("admin", tctx, "p2p-v4", "compat-none") is None

    with pytest.raises(
        TypeError, match=r"^ipaddress_allocator\.net_request: svc_xpath must be a string$"
    ):
        rm.ipaddress_allocator.net_request(tctx, None, "admin", "p2p-v4", "k", 30)
    with pytest.raises(
        TypeError, match=r"^ipaddress_allocator\.net_request: username must be a string$"
    ):
        rm.ipaddress_allocator.net_request(tctx, "/vpn", None, "p2p-v4", "k", 30)
    with pytest.raises(
        TypeError, match=r"^ipaddress_allocator\.net_request: invert must be a boolean$"
    ):
        rm.ipaddress_allocator.net_request(tctx, "/vpn", "admin", "p2p-v4", "k", 30, invert=0)
    with pytest.raises(
        TypeError, match=r"^ipaddress_allocator\.net_read: username must be a string$"
    ):
        rm.ipaddress_allocator.net_read(None, tctx, "p2p-v4", "compat-net1")


def test_pont_direct_unit_and_mutation_killers(monkeypatch):
    import os
    import threading
    import grpc

    # 1. Constants & `unsupported` & `ErreurPont`.
    assert _pont.VARIABLE_ADDRESS == "NOS_PONT_ADRESSE"
    assert _pont.VARIABLE_TOKEN == "NOS_PONT_JETON"
    assert _pont.VARIABLE_VM == "NOS_VM_NOM"
    assert _pont.VARIABLE_TRACEPARENT == "TRACEPARENT"
    assert _pont.TOKEN_METADATA == "nos-jeton"
    assert _pont.VERSION_PROTOCOL == 1
    assert _pont.SUFFIX_UNSUPPORTED == "non pris en charge par NOS"
    assert _pont.ErreurPont.CODE_UNKNOWN == 0
    assert _pont.ErreurPont.CODE_DATA == 1
    assert _pont.ErreurPont.CODE_CONFLICT == 2
    assert _pont.ErreurPont.CODE_TIMEOUT == 3
    assert _pont.ErreurPont.CODE_UNSUPPORTED == 4
    assert _pont.ErreurPont.CODE_INTERNAL == 5
    assert _pont.ErreurPont.CODE_EXCEPTION == 6
    assert _pont.ErreurPont.CODE_RESOURCE_EXHAUSTED == 9

    unsup = _pont.unsupported("featX")
    assert type(unsup) is NotImplementedError
    assert str(unsup) == "featX : non pris en charge par NOS"

    ep_default = _pont.ErreurPont()
    assert ep_default.code == 0
    assert ep_default.class_name == ""
    assert ep_default.message == ""
    assert ep_default.trace == ""
    assert str(ep_default) == "bridge error"
    assert str(_pont.ErreurPont(class_name="ClsOnly")) == "ClsOnly"
    assert str(_pont.ErreurPont(class_name="Cls", message="Msg")) == "Msg"

    # 2. `bridge_address` & `read_token`.
    _pont.reset()
    monkeypatch.delenv("NOS_PONT_ADRESSE", raising=False)
    with pytest.raises(maagic.Error, match=r"^variable NOS_PONT_ADRESSE missing$"):
        _pont.bridge_address()
    monkeypatch.setenv("NOS_PONT_ADRESSE", "/tmp/p.sock")
    assert _pont.bridge_address() == "unix:/tmp/p.sock"
    monkeypatch.setenv("NOS_PONT_ADRESSE", "unix:/tmp/p.sock")
    assert _pont.bridge_address() == "unix:/tmp/p.sock"

    monkeypatch.delenv("NOS_PONT_JETON", raising=False)
    with pytest.raises(maagic.Error, match=r"^variable NOS_PONT_JETON missing$"):
        _pont.read_token()
    monkeypatch.setenv("NOS_PONT_JETON", "tok-secret")
    assert _pont.read_token() == "tok-secret"
    assert "NOS_PONT_JETON" not in os.environ
    assert _pont.read_token() == "tok-secret"
    _pont.reset()

    # 3. `watch_parent`, `traceparent`, `set_traceparent`, `set_transaction`.
    stop0 = _pont.watch_parent(0, lambda: None)
    assert isinstance(stop0, threading.Event)
    assert not stop0.is_set()

    triggered = threading.Event()
    calls = [0]
    real_ppid = os.getppid()

    def fake_getppid():
        calls[0] += 1
        return real_ppid if calls[0] <= 1 else real_ppid + 1

    monkeypatch.setattr(os, "getppid", fake_getppid)
    stop1 = _pont.watch_parent(1, triggered.set)
    try:
        assert triggered.wait(timeout=1.5)
    finally:
        stop1.set()
        monkeypatch.undo()

    _pont.reset()
    monkeypatch.setenv("TRACEPARENT", "00-fixed-trace-01")
    assert _pont.traceparent() == "00-fixed-trace-01"
    _pont.set_traceparent("00-thread-local-01")
    assert _pont.traceparent() == "00-thread-local-01"
    _pont.set_traceparent(None)
    assert _pont.traceparent() == "00-fixed-trace-01"
    _pont.reset()
    monkeypatch.delenv("TRACEPARENT", raising=False)
    gen_tp = _pont.traceparent()
    assert gen_tp.startswith("00-") and gen_tp.endswith("-01") and len(gen_tp) == 55

    _pont.set_transaction(12)
    assert _pont._transaction.value == 12
    _pont.set_transaction(0)
    assert not hasattr(_pont._transaction, "value")

    # 4. `_infer_data_errno` & `convert_error` every branch.
    assert _pont._infer_data_errno("element n'existe pas") == ncs_error.ERR_NOEXISTS
    assert _pont._infer_data_errno("path not found") == ncs_error.ERR_NOEXISTS
    assert _pont._infer_data_errno("already exists here") == ncs_error.ERR_ALREADY_EXISTS
    assert _pont._infer_data_errno("existe déjà") == ncs_error.ERR_ALREADY_EXISTS
    assert _pont._infer_data_errno("node is read-only") == ncs_error.ERR_NOT_WRITABLE
    assert _pont._infer_data_errno("champ en lecture seule") == ncs_error.ERR_NOT_WRITABLE
    assert _pont._infer_data_errno("invalid value") == ncs_error.ERR_BADTYPE
    assert _pont._infer_data_errno("hors limites") == ncs_error.ERR_BADTYPE
    assert _pont._infer_data_errno("unexpected failure") == ncs_error.ERR_EXTERNAL

    assert _pont.convert_error(None) is None
    assert _pont.convert_error(_pont.ErreurPont(code=0, class_name="", message="")) is None

    e_timeout = _pont.convert_error(_pont.ErreurPont(code=3, message="too slow"))
    assert type(e_timeout) is TimeoutError and str(e_timeout) == "too slow"

    e_unsup = _pont.convert_error(_pont.ErreurPont(code=4, message="opX"))
    assert type(e_unsup) is NotImplementedError and str(e_unsup) == "opX : non pris en charge par NOS"

    e_int5 = _pont.convert_error(_pont.ErreurPont(code=5, message="boom"))
    assert str(e_int5) == "erreur interne du serveur : boom"
    assert e_int5.confd_errno == ncs_error.ERR_INTERNAL and e_int5.code == 5

    e_int0 = _pont.convert_error(_pont.ErreurPont(code=0, class_name="UnknownCls", message=""))
    assert str(e_int0) == "erreur interne du serveur : UnknownCls"
    assert e_int0.confd_errno == ncs_error.ERR_INTERNAL and e_int0.code == 0

    e_ext = _pont.convert_error(_pont.ErreurPont(code=6, message="py crash"))
    assert str(e_ext) == "py crash" and e_ext.confd_errno == ncs_error.ERR_EXTERNAL and e_ext.code == 6

    e_path = _pont.convert_error(_pont.ErreurPont(code=1, message="/ex:vpn : not found"))
    assert e_path.path == "/ex:vpn" and e_path.confd_errno == ncs_error.ERR_NOEXISTS and e_path.code == 1

    e_nopath = _pont.convert_error(_pont.ErreurPont(code=1, message="bad type"))
    assert e_nopath.path is None and e_nopath.confd_errno == ncs_error.ERR_BADTYPE

    # 5. `ClientPont.call` gRPC status error conversions & timeouts.
    client_obj = object.__new__(_pont.ClientPont)
    client_obj._grpc = grpc
    client_obj._token = "secret-tok"
    client_obj._vm = "vm1"
    recorded = {}

    class FakeRpcError(grpc.RpcError):
        def __init__(self, status):
            self._status = status

        def code(self):
            return self._status

    def make_stub(behavior):
        class Stub:
            def OpenSession(self, req, timeout=None, metadata=None):
                recorded["timeout"] = timeout
                recorded["metadata"] = metadata
                return behavior()

            def Read(self, req, timeout=None, metadata=None):
                recorded["timeout"] = timeout
                recorded["metadata"] = metadata
                return behavior()

        return Stub()

    client_obj._stub = make_stub(lambda: types.SimpleNamespace(error=None))
    client_obj.call("OpenSession", object())
    assert recorded["timeout"] == 30
    assert recorded["metadata"] == (("nos-jeton", "secret-tok"),)

    client_obj.call("Read", object())
    assert recorded["timeout"] == 120

    client_obj._stub = make_stub(lambda: (_ for _ in ()).throw(FakeRpcError(grpc.StatusCode.UNAVAILABLE)))
    with pytest.raises(ConnectionError, match=r"^bridge call failed$"):
        client_obj.call("Read", object())

    client_obj._stub = make_stub(lambda: (_ for _ in ()).throw(FakeRpcError(grpc.StatusCode.DEADLINE_EXCEEDED)))
    with pytest.raises(TimeoutError, match=r"^bridge call failed$"):
        client_obj.call("Read", object())

    client_obj._stub = make_stub(lambda: (_ for _ in ()).throw(FakeRpcError(grpc.StatusCode.UNAUTHENTICATED)))
    with pytest.raises(maagic.Error, match=r"^token refused by the server$"):
        client_obj.call("Read", object())

    client_obj._stub = make_stub(lambda: (_ for _ in ()).throw(FakeRpcError(grpc.StatusCode.PERMISSION_DENIED)))
    with pytest.raises(maagic.Error, match=r"^bridge call refused \(PERMISSION_DENIED\)$"):
        client_obj.call("Read", object())

