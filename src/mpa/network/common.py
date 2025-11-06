#
# Copyright (c) 2025 Contributors to the Eclipse Foundation.
#
# See the NOTICE file(s) distributed with this work for additional
# information regarding copyright ownership.
#
# This program and the accompanying materials are made available under the
# terms of the Apache License, Version 2.0 which is available at
# https://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0
#
from enum import Enum

from mpa.communication.common import get_lan_interfaces
from mpa.network.wifi_common import get_wifi_interfaces


class NetlinkEvents(Enum):
    RTM_NEWNEIGH = "RTM_NEWNEIGH"
    RTM_DELNEIGH = "RTM_DELNEIGH"
    RTM_NEWLINK = "RTM_NEWLINK"
    RTM_DELLINK = "RTM_DELLINK"
    RTM_NEWADDR = "RTM_NEWADDR"
    RTM_DELADDR = "RTM_DELADDR"
    RTM_NEWROUTE = "RTM_NEWROUTE"
    RTM_DELROUTE = "RTM_DELROUTE"


# those routes do not require via or dev
GLOBAL_ROUTES = [
    "blackhole",
    "unreachable",
    "throw",
    "prohibit",
]
TYPES = ["nat", "local", "unicast", "broadcast", "multicast"] + GLOBAL_ROUTES
SCOPES = ["link", "host", "global"]
# each route can have numerical id of entity responsible for adding it
# which are defined in /etc/iproute2/rt_protos
# We've chosen this number to mark routes installed by our mgmtd daemons
RTPROTO_MPA = 200
DEFAULT_VLAN_METRIC = 101

LAN_WIFI_INTERFACES = list(get_lan_interfaces() | get_wifi_interfaces())
AVAILABLE_REGDOMS = ["DE", "PL", "BE"]
