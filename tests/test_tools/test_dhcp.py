"""Tests for DHCP tools (backend-aware leases + manage range/host, v0.5)."""

from __future__ import annotations

from unittest.mock import AsyncMock

from opnsense_mcp.tools.dhcp import (
    opn_list_dhcp_leases,
    opn_list_dnsmasq_hosts,
    opn_list_dnsmasq_ranges,
    opn_list_kea_reservations,
    opn_manage_dnsmasq_host,
    opn_manage_dnsmasq_range,
    opn_manage_kea_reservation,
    opn_reconfigure_dnsmasq,
)


class TestListDhcpLeasesExplicitBackend:
    async def test_dnsmasq_backend(self, mock_api, mock_ctx):
        mock_api.post = AsyncMock(return_value={"rows": [{"hostname": "pc"}], "rowCount": 1})
        result = await opn_list_dhcp_leases(mock_ctx, backend="dnsmasq", search="pc", limit=10)
        mock_api.post.assert_called_once_with(
            "dnsmasq.leases.search",
            {"current": 1, "rowCount": 10, "searchPhrase": "pc"},
        )
        assert result["backend"] == "dnsmasq"
        assert result["rowCount"] == 1

    async def test_kea_backend(self, mock_api, mock_ctx):
        mock_api.post = AsyncMock(return_value={"rows": []})
        result = await opn_list_dhcp_leases(mock_ctx, backend="kea")
        mock_api.post.assert_called_once_with(
            "kea.leases4.search",
            {"current": 1, "rowCount": 50, "searchPhrase": ""},
        )
        assert result["backend"] == "kea"

    async def test_isc_backend_uses_get(self, mock_api, mock_ctx):
        mock_api.get = AsyncMock(return_value={"rows": [{"address": "10.0.0.5"}]})
        result = await opn_list_dhcp_leases(mock_ctx, backend="isc")
        mock_api.get.assert_called_once_with("dhcpv4.leases.search")
        assert result["backend"] == "isc"
        assert result["rows"] == [{"address": "10.0.0.5"}]


class TestListDhcpLeasesAutoDetection:
    async def test_auto_uses_cached_inventory(self, mock_api, mock_ctx, mock_config_cache):
        mock_config_cache._loaded_at = 1.0
        mock_config_cache._stale = False
        mock_config_cache._inventory = {"dhcp": {"active": "kea"}}
        mock_api.post = AsyncMock(return_value={"rows": []})
        result = await opn_list_dhcp_leases(mock_ctx)
        assert result["backend"] == "kea"
        assert mock_api.post.call_args[0][0] == "kea.leases4.search"

    async def test_auto_detects_when_cache_unloaded(self, mock_api, mock_ctx):
        # dnsmasq running -> chosen; detection calls get() for statuses/leases
        mock_api.get = AsyncMock(
            side_effect=[
                {"status": "running"},  # dnsmasq.service.status
                {"rows": []},  # dnsmasq.leases.search (count)
                {"status": "disabled"},  # kea.service.status
                {"rows": []},  # dhcpv4.leases.search (isc probe)
            ]
        )
        mock_api.post = AsyncMock(return_value={"rows": [{"hostname": "x"}]})
        result = await opn_list_dhcp_leases(mock_ctx)
        assert result["backend"] == "dnsmasq"
        mock_api.post.assert_called_once()

    async def test_auto_no_backend_returns_error(self, mock_api, mock_ctx):
        mock_api.get = AsyncMock(
            side_effect=[
                {"status": "stopped"},  # dnsmasq not running
                {"status": "disabled"},  # kea disabled
                {},  # isc probe -> dict but no running backend
            ]
        )
        result = await opn_list_dhcp_leases(mock_ctx)
        assert result["error_type"] == "not_found"
        assert "dnsmasq" in result["error"]


class TestListDnsmasqRanges:
    async def test_calls_search_range(self, mock_api, mock_ctx):
        mock_api.post = AsyncMock(return_value={"rows": []})
        await opn_list_dnsmasq_ranges(mock_ctx, search="lan", limit=20)
        mock_api.post.assert_called_once_with(
            "dnsmasq.settings.search_range",
            {"current": 1, "rowCount": 20, "searchPhrase": "lan"},
        )


class TestManageDnsmasqRange:
    async def test_add_requires_fields(self, mock_api_writes, mock_ctx_writes):
        result = await opn_manage_dnsmasq_range(mock_ctx_writes, action="add", interface="lan")
        assert result["error_type"] == "validation"
        assert "start_addr" in result["error"]

    async def test_add_creates_and_reconfigures(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock(
            side_effect=[
                {"result": "saved", "uuid": "range-1"},
                {"status": "ok"},
            ]
        )
        result = await opn_manage_dnsmasq_range(
            mock_ctx_writes,
            action="add",
            interface="lan",
            start_addr="192.168.1.100",
            end_addr="192.168.1.200",
        )
        endpoints = [c[0][0] for c in mock_api_writes.post.call_args_list]
        assert endpoints == ["dnsmasq.settings.add_range", "dnsmasq.service.reconfigure"]
        config = mock_api_writes.post.call_args_list[0][0][1]["range"]
        assert config["lease_time"] == "24h"  # default
        assert config["enabled"] == "1"
        assert result["uuid"] == "range-1"
        assert result["reconfigure_status"] == "ok"

    async def test_add_ipv6_range(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock(side_effect=[{"uuid": "r6"}, {"status": "ok"}])
        await opn_manage_dnsmasq_range(
            mock_ctx_writes,
            action="add",
            interface="lan",
            start_addr="::100",
            end_addr="::200",
            prefix_len="64",
            ra_mode="slaac",
        )
        config = mock_api_writes.post.call_args_list[0][0][1]["range"]
        assert config["prefix_len"] == "64"
        assert config["ra_mode"] == "slaac"

    async def test_update_requires_uuid(self, mock_ctx_writes):
        result = await opn_manage_dnsmasq_range(mock_ctx_writes, action="update", lease_time="1h")
        assert result["error_type"] == "validation"

    async def test_update_sends_only_provided(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock(side_effect=[{"result": "saved"}, {"status": "ok"}])
        await opn_manage_dnsmasq_range(mock_ctx_writes, action="update", uuid="range-1", lease_time="12h")
        call = mock_api_writes.post.call_args_list[0]
        assert call[0][0] == "dnsmasq.settings.set_range"
        assert call[0][1] == {"range": {"lease_time": "12h"}}
        assert call[1]["path_suffix"] == "range-1"

    async def test_delete_reconfigures(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock(side_effect=[{"result": "deleted"}, {"status": "ok"}])
        result = await opn_manage_dnsmasq_range(mock_ctx_writes, action="delete", uuid="range-1")
        endpoints = [c[0][0] for c in mock_api_writes.post.call_args_list]
        assert endpoints == ["dnsmasq.settings.del_range", "dnsmasq.service.reconfigure"]
        assert result["uuid"] == "range-1"

    async def test_writes_disabled(self, mock_ctx_no_writes):
        result = await opn_manage_dnsmasq_range(
            mock_ctx_no_writes, action="add", interface="lan", start_addr="a", end_addr="b"
        )
        assert result["error_type"] == "writes_disabled"


class TestListDnsmasqHosts:
    async def test_calls_search_host(self, mock_api, mock_ctx):
        mock_api.post = AsyncMock(return_value={"rows": []})
        await opn_list_dnsmasq_hosts(mock_ctx, search="nas", limit=20)
        mock_api.post.assert_called_once_with(
            "dnsmasq.settings.search_host",
            {"current": 1, "rowCount": 20, "searchPhrase": "nas"},
        )


class TestManageDnsmasqHost:
    async def test_add_requires_ip_and_mac(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock()
        result = await opn_manage_dnsmasq_host(mock_ctx_writes, action="add", ip="192.168.1.50")
        assert result["error_type"] == "validation"
        assert "mac" in result["error"]
        mock_api_writes.post.assert_not_called()

    async def test_add_maps_fields_and_reconfigures(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock(
            side_effect=[
                {"result": "saved", "uuid": "host-1"},
                {"status": "ok"},
            ]
        )
        result = await opn_manage_dnsmasq_host(
            mock_ctx_writes,
            action="add",
            ip="192.168.1.50",
            mac="aa:bb:cc:dd:ee:ff",
            hostname="nas",
            description="NAS",
        )
        endpoints = [c[0][0] for c in mock_api_writes.post.call_args_list]
        assert endpoints == ["dnsmasq.settings.add_host", "dnsmasq.service.reconfigure"]
        config = mock_api_writes.post.call_args_list[0][0][1]["host"]
        # The hosts model has no 'enabled' field; only model field names are sent.
        assert config == {"ip": "192.168.1.50", "hwaddr": "aa:bb:cc:dd:ee:ff", "host": "nas", "descr": "NAS"}
        assert result["uuid"] == "host-1"
        assert result["reconfigure_status"] == "ok"

    async def test_update_requires_uuid(self, mock_ctx_writes):
        result = await opn_manage_dnsmasq_host(mock_ctx_writes, action="update", ip="192.168.1.51")
        assert result["error_type"] == "validation"

    async def test_update_sends_only_provided(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock(side_effect=[{"result": "saved"}, {"status": "ok"}])
        await opn_manage_dnsmasq_host(mock_ctx_writes, action="update", uuid="host-1", ip="192.168.1.51")
        call = mock_api_writes.post.call_args_list[0]
        assert call[0][0] == "dnsmasq.settings.set_host"
        assert call[0][1] == {"host": {"ip": "192.168.1.51"}}
        assert call[1]["path_suffix"] == "host-1"

    async def test_delete_reconfigures(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock(side_effect=[{"result": "deleted"}, {"status": "ok"}])
        result = await opn_manage_dnsmasq_host(mock_ctx_writes, action="delete", uuid="host-1")
        endpoints = [c[0][0] for c in mock_api_writes.post.call_args_list]
        assert endpoints == ["dnsmasq.settings.del_host", "dnsmasq.service.reconfigure"]
        assert mock_api_writes.post.call_args_list[0][1]["path_suffix"] == "host-1"
        assert result["uuid"] == "host-1"

    async def test_writes_disabled(self, mock_ctx_no_writes):
        result = await opn_manage_dnsmasq_host(
            mock_ctx_no_writes, action="add", ip="192.168.1.50", mac="aa:bb:cc:dd:ee:ff"
        )
        assert result["error_type"] == "writes_disabled"


class TestReconfigureDnsmasq:
    async def test_reconfigures(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock(return_value={"status": "ok"})
        result = await opn_reconfigure_dnsmasq(mock_ctx_writes)
        mock_api_writes.post.assert_called_once_with("dnsmasq.service.reconfigure")
        assert result == {"status": "ok", "service": "dnsmasq"}

    async def test_writes_disabled(self, mock_ctx_no_writes):
        result = await opn_reconfigure_dnsmasq(mock_ctx_no_writes)
        assert result["error_type"] == "writes_disabled"


class TestListKeaReservations:
    async def test_calls_search_reservation(self, mock_api, mock_ctx):
        mock_api.post = AsyncMock(return_value={"rows": []})
        await opn_list_kea_reservations(mock_ctx, search="nas", limit=20)
        mock_api.post.assert_called_once_with(
            "kea.dhcpv4.search_reservation",
            {"current": 1, "rowCount": 20, "searchPhrase": "nas"},
        )


_KEA_SUBNETS = {
    "rows": [
        {"uuid": "subnet-lan", "subnet": "192.168.1.0/24"},
        {"uuid": "subnet-iot", "subnet": "192.168.70.0/24"},
    ]
}


class TestManageKeaReservation:
    async def test_add_requires_ip_and_mac(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock()
        result = await opn_manage_kea_reservation(mock_ctx_writes, action="add", ip="192.168.1.50")
        assert result["error_type"] == "validation"
        assert "mac" in result["error"]
        mock_api_writes.post.assert_not_called()

    async def test_add_rejects_invalid_ip(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock()
        result = await opn_manage_kea_reservation(
            mock_ctx_writes, action="add", ip="192.168.1.999", mac="aa:bb:cc:dd:ee:ff"
        )
        assert result["error_type"] == "validation"
        mock_api_writes.post.assert_not_called()

    async def test_add_auto_selects_subnet_and_reconfigures(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock(
            side_effect=[
                _KEA_SUBNETS,
                {"result": "saved", "uuid": "res-1"},
                {"status": "ok"},
            ]
        )
        result = await opn_manage_kea_reservation(
            mock_ctx_writes,
            action="add",
            ip="192.168.70.52",
            mac="aa:bb:cc:dd:ee:ff",
            hostname="console",
            description="Console",
        )
        endpoints = [c[0][0] for c in mock_api_writes.post.call_args_list]
        assert endpoints == [
            "kea.dhcpv4.search_subnet",
            "kea.dhcpv4.add_reservation",
            "kea.service.reconfigure",
        ]
        config = mock_api_writes.post.call_args_list[1][0][1]["reservation"]
        assert config == {
            "subnet": "subnet-iot",
            "ip_address": "192.168.70.52",
            "hw_address": "aa:bb:cc:dd:ee:ff",
            "hostname": "console",
            "description": "Console",
        }
        assert result["uuid"] == "res-1"
        assert result["reconfigure_status"] == "ok"

    async def test_add_with_explicit_subnet_skips_lookup(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock(side_effect=[{"result": "saved", "uuid": "res-2"}, {"status": "ok"}])
        await opn_manage_kea_reservation(
            mock_ctx_writes, action="add", ip="192.168.1.50", mac="aa:bb:cc:dd:ee:ff", subnet="subnet-lan"
        )
        endpoints = [c[0][0] for c in mock_api_writes.post.call_args_list]
        assert endpoints == ["kea.dhcpv4.add_reservation", "kea.service.reconfigure"]
        assert mock_api_writes.post.call_args_list[0][0][1]["reservation"]["subnet"] == "subnet-lan"

    async def test_add_no_matching_subnet(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock(return_value=_KEA_SUBNETS)
        result = await opn_manage_kea_reservation(mock_ctx_writes, action="add", ip="10.0.0.5", mac="aa:bb:cc:dd:ee:ff")
        assert result["error_type"] == "validation"
        mock_api_writes.post.assert_called_once()  # only the subnet lookup

    async def test_update_requires_uuid(self, mock_ctx_writes):
        result = await opn_manage_kea_reservation(mock_ctx_writes, action="update", ip="192.168.1.51")
        assert result["error_type"] == "validation"

    async def test_update_sends_only_provided(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock(side_effect=[{"result": "saved"}, {"status": "ok"}])
        await opn_manage_kea_reservation(mock_ctx_writes, action="update", uuid="res-1", ip="192.168.1.51")
        call = mock_api_writes.post.call_args_list[0]
        assert call[0][0] == "kea.dhcpv4.set_reservation"
        assert call[0][1] == {"reservation": {"ip_address": "192.168.1.51"}}
        assert call[1]["path_suffix"] == "res-1"

    async def test_delete_reconfigures(self, mock_api_writes, mock_ctx_writes):
        mock_api_writes.post = AsyncMock(side_effect=[{"result": "deleted"}, {"status": "ok"}])
        result = await opn_manage_kea_reservation(mock_ctx_writes, action="delete", uuid="res-1")
        endpoints = [c[0][0] for c in mock_api_writes.post.call_args_list]
        assert endpoints == ["kea.dhcpv4.del_reservation", "kea.service.reconfigure"]
        assert mock_api_writes.post.call_args_list[0][1]["path_suffix"] == "res-1"
        assert result["uuid"] == "res-1"

    async def test_writes_disabled(self, mock_ctx_no_writes):
        result = await opn_manage_kea_reservation(
            mock_ctx_no_writes, action="add", ip="192.168.1.50", mac="aa:bb:cc:dd:ee:ff"
        )
        assert result["error_type"] == "writes_disabled"
