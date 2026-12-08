#!/usr/bin/env python3
"""
Field mappings for MikroTik SwOS (CRS/RB series switches)

Tested with:
- CRS305-1G-4S+ (SwOS 2.17)
- CRS310-8G+2S+ (SwOS 2.17)
- CSS326-24G-2S+ (SwOS 2.18)
"""

from .field_maps import FieldMap


SWOS_FIELD_MAP = FieldMap(
    platform_name="SwOS",
    platform_type="swos",

    # Endpoints (same for both platforms)
    endpoint_system="sys.b",
    endpoint_link="link.b",
    endpoint_poe="poe.b",
    endpoint_lag="lacp.b",
    endpoint_vlan_port="fwd.b",
    endpoint_vlan_table="vlan.b",
    endpoint_snmp="snmp.b",
    endpoint_password="!pwd.b",

    # Password field (!pwd.b)
    password_field="pwd",

    # System fields (sys.b)
    system_uptime="upt",
    system_uptime_scale=100,  # Web UI: {n:"Uptime",scale:100,id:"upt"}
    system_current_ip="cip",
    system_mac="mac",
    system_serial="sid",
    system_identity="id",
    system_version="ver",
    system_model="brd",
    system_build_date="bld",
    system_static_ip="ip",
    system_address_acquisition="iptp",
    system_allow_from_ip="alla",
    system_allow_from_bits="allm",
    system_allow_from_ports="allp",
    system_allow_from_vlan="avln",
    # SwOS-specific fields
    system_temperature="temp",
    system_fan1="fan1",
    system_fan2="fan2",
    system_poe_available="poe",
    system_management="mgmt",

    # Port/Link fields (link.b)
    port_enabled="en",
    port_names="nm",
    port_auto_neg="an",
    port_duplex_config="dpxc",
    port_duplex_status="dpx",
    port_link_up="lnk",
    port_link_paused="paus",
    port_speed="spd",
    port_speed_config="spdc",
    # Same list in every full SwOS reference in webui_reference/
    port_speed_names=('10M', '100M', '1G', '10G', '5G', '2.5G', '40G'),
    port_flow_tx="fctc",
    port_flow_rx="fctr",
    port_last_link_change=None,  # SwOS Lite only
    port_count="prt",  # Explicit field in SwOS
    port_sfp_count="sfp",
    port_sfp_offset="sfpo",

    # PoE fields (poe.b)
    # Verified with CRS328-24P-4S+ (SwOS 2.18), and cross-checked against the
    # PoE page definition in webui_reference/CSS326-24G-2S+/index.html
    poe_mode="poe",
    poe_priority="prio",
    poe_voltage="lvl",  # Voltage level config (auto/low/high)
    poe_status="poes",
    poe_standard="std",  # PoE standard (af/at/bt)
    poe_current="curr",
    poe_voltage_actual="volt",  # Actual voltage reading
    poe_power="pwr",
    poe_lldp="lldp",  # LLDP bitmask
    poe_lldp_power="ldpw",

    # LAG fields (lacp.b)
    lag_mode="mode",
    lag_trunk="sgrp",  # SwOS: sgrp (selected group), SwOS Lite: i02 (trunk)
    lag_group="grp",
    lag_partner="mac",

    # VLAN table fields (vlan.b)
    vlan_id="vid",
    vlan_members="mbr",
    vlan_igmp="igmp",
    # SwOS-specific VLAN fields
    vlan_name="nm",
    vlan_isolation="piso",
    vlan_learning="lrn",
    vlan_mirror="mrr",

    # VLAN per-port fields (fwd.b)
    vlan_port_mode="vlan",
    vlan_port_receive="vlni",
    vlan_port_default_id="dvid",
    vlan_port_force_id="fvid",
    vlan_port_modes=('Disabled', 'Optional', 'Enabled', 'Strict'),
    # SwOS-specific forwarding fields
    vlan_port_forwarding="fp",  # Note: fp1, fp2, etc. per port
    vlan_port_lock="lck",
    vlan_port_ingress_mirror="imr",
    vlan_port_egress_mirror="omr",

    # SNMP fields (snmp.b)
    snmp_enabled="en",
    snmp_community="com",
    snmp_contact="ci",
    snmp_location="loc",
)
