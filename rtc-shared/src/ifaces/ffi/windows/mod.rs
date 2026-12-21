#![allow(unused, non_upper_case_globals)]

use winapi::shared::basetsd::{UINT8, UINT32, ULONG64};
use winapi::shared::guiddef::GUID;
use winapi::shared::minwindef::{BYTE, DWORD, PULONG, ULONG};
use winapi::shared::ws2def::SOCKET_ADDRESS;
use winapi::um::winnt::{PCHAR, PVOID, PWCHAR, WCHAR};

const MAX_ADAPTER_ADDRESS_LENGTH: usize = 8;
const ZONE_INDICES_LENGTH: usize = 16;
const MAX_DHCPV6_DUID_LENGTH: usize = 130;
const MAX_DNS_SUFFIX_STRING_LENGTH: usize = 256;

pub const IP_ADAPTER_IPV4_ENABLED: DWORD = 0x0080;
pub const IP_ADAPTER_IPV6_ENABLED: DWORD = 0x0100;

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::{io, mem, ptr};

use winapi::shared::winerror::{
    ERROR_ADDRESS_NOT_ASSOCIATED, ERROR_BUFFER_OVERFLOW, ERROR_INVALID_PARAMETER, ERROR_NO_DATA,
    ERROR_NOT_ENOUGH_MEMORY, ERROR_SUCCESS,
};
use winapi::shared::ws2def::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN};
use winapi::shared::ws2ipdef::SOCKADDR_IN6;

const PREALLOC_ADAPTERS_LEN: usize = 15 * 1024;

use crate::ifaces::{Interface, Kind, NextHop};

#[link(name = "iphlpapi")]
unsafe extern "system" {
    pub fn GetAdaptersAddresses(
        family: ULONG,
        flags: ULONG,
        reserved: PVOID,
        addresses: *mut u8,
        size: PULONG,
    ) -> ULONG;
}

#[repr(C)]
pub struct IpAdapterAddresses {
    pub head: IpAdapterAddressesHead,
    pub all: IpAdaptersAddressesAll,
    pub xp: IpAdaptersAddressesXp,
    pub vista: IpAdaptersAddressesVista,
}

#[repr(C)]
pub struct IpAdapterAddressesHead {
    pub length: ULONG,
    if_index: DWORD,
}

/// All Windows & Later
#[repr(C)]
pub struct IpAdaptersAddressesAll {
    pub next: *const IpAdapterAddresses,
    pub adapter_name: PCHAR,
    pub first_unicast_address: *const IpAdapterUnicastAddress,
    first_anycast_address: *const IpAdapterAnycastAddress,
    first_multicast_address: *const IpAdapterMulticastAddress,
    first_dns_server_address: *const IpAdapterDnsServerAddress,
    dns_suffix: PWCHAR,
    pub description: PWCHAR,
    friendly_name: PWCHAR,
    pub physical_address: [BYTE; MAX_ADAPTER_ADDRESS_LENGTH],
    pub physical_address_length: DWORD,
    pub flags: DWORD,
    mtu: DWORD,
    pub if_type: DWORD,
    oper_status: IfOperStatus,
}

/// Windows XP & Later
#[repr(C)]
pub struct IpAdaptersAddressesXp {
    pub ipv6_if_index: DWORD,
    pub zone_indices: [DWORD; ZONE_INDICES_LENGTH],
    first_prefix: *const IpAdapterPrefix,
}

/// Windows Vista & Later
#[repr(C)]
pub struct IpAdaptersAddressesVista {
    transmit_link_speed: ULONG64,
    receive_link_speed: ULONG64,
    first_wins_server_address: *const IpAdapterWinsServerAddress,
    first_gateway_address: *const IpAdapterGatewayAddress,
    ipv4_metric: ULONG,
    ipv6_metric: ULONG,
    luid: IfLuid,
    dhcpv4_server: SOCKET_ADDRESS,
    compartment_id: UINT32,
    network_guid: GUID,
    connection_type: NetIfConnectionType,
    tunnel_type: TunnelType,
    dhcpv6_server: SOCKET_ADDRESS,
    dhcpv6_client_duid: [BYTE; MAX_DHCPV6_DUID_LENGTH],
    dhcpv6_client_duid_length: ULONG,
    dhcpv6_iaid: ULONG,
    first_dns_suffix: *const IpAdapterDnsSuffix,
}

#[repr(C)]
pub struct IpAdapterUnicastAddress {
    pub length: ULONG,
    flags: DWORD,
    pub next: *const IpAdapterUnicastAddress,
    pub address: SOCKET_ADDRESS,
    prefix_origin: IpPrefixOrigin,
    suffix_origin: IpSuffixOrigin,
    pub dad_state: IpDadState,
    valid_lifetime: ULONG,
    preferred_lifetime: ULONG,
    lease_lifetime: ULONG,
    on_link_prefix_length: UINT8,
}

#[repr(C)]
pub struct IpAdapterAnycastAddress {
    length: ULONG,
    flags: DWORD,
    next: *const IpAdapterAnycastAddress,
    address: SOCKET_ADDRESS,
}

#[repr(C)]
pub struct IpAdapterMulticastAddress {
    length: ULONG,
    flags: DWORD,
    next: *const IpAdapterMulticastAddress,
    address: SOCKET_ADDRESS,
}

#[repr(C)]
pub struct IpAdapterDnsServerAddress {
    length: ULONG,
    reserved: DWORD,
    next: *const IpAdapterDnsServerAddress,
    address: SOCKET_ADDRESS,
}

#[repr(C)]
pub struct IpAdapterPrefix {
    length: ULONG,
    flags: DWORD,
    next: *const IpAdapterPrefix,
    address: SOCKET_ADDRESS,
    prefix_length: ULONG,
}

#[repr(C)]
pub struct IpAdapterWinsServerAddress {
    length: ULONG,
    reserved: DWORD,
    next: *const IpAdapterWinsServerAddress,
    address: SOCKET_ADDRESS,
}

#[repr(C)]
pub struct IpAdapterGatewayAddress {
    length: ULONG,
    reserved: DWORD,
    next: *const IpAdapterGatewayAddress,
    address: SOCKET_ADDRESS,
}

#[repr(C)]
pub struct IpAdapterDnsSuffix {
    next: *const IpAdapterDnsSuffix,
    string: [WCHAR; MAX_DNS_SUFFIX_STRING_LENGTH],
}

bitflags! {
    // Embedded in `IpAdaptersAddressesVista`, so it must keep the layout of its `ULONG64`.
    #[repr(transparent)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    struct IfLuid: ULONG64 {
        const Reserved = 0x0000000000FFFFFF;
        const NetLuidIndex = 0x0000FFFFFF000000;
        const IfType = 0xFFFF00000000000;
    }
}

#[repr(C)]
#[non_exhaustive]
pub enum IpPrefixOrigin {
    Other = 0,
    Manual,
    WellKnown,
    Dhcp,
    RouterAdvertisement,
    Unchanged = 16,
}

#[repr(C)]
#[non_exhaustive]
pub enum IpSuffixOrigin {
    Other = 0,
    Manual,
    WellKnown,
    Dhcp,
    LinkLayerAddress,
    Random,
    Unchanged = 16,
}

#[derive(PartialEq, Eq)]
#[repr(C)]
#[non_exhaustive]
pub enum IpDadState {
    Invalid = 0,
    Tentative,
    Duplicate,
    Deprecated,
    Preferred,
}

#[repr(C)]
#[non_exhaustive]
pub enum IfOperStatus {
    Up = 1,
    Down = 2,
    Testing = 3,
    Unknown = 4,
    Dormant = 5,
    NotPresent = 6,
    LowerLayerDown = 7,
}

#[repr(C)]
#[non_exhaustive]
pub enum NetIfConnectionType {
    Dedicated = 1,
    Passive = 2,
    Demand = 3,
    Maximum = 4,
}

#[repr(C)]
#[non_exhaustive]
pub enum TunnelType {
    None = 0,
    Other = 1,
    Direct = 2,
    V6ToV4 = 11,
    Isatap = 13,
    Teredo = 14,
    IpHttps = 15,
}

unsafe fn v4_socket_from_adapter(unicast_addr: &IpAdapterUnicastAddress) -> SocketAddrV4 {
    unsafe {
        let socket_addr = &unicast_addr.address;

        let in_addr: SOCKADDR_IN = mem::transmute(*socket_addr.lpSockaddr);
        let sin_addr = in_addr.sin_addr.S_un;

        let v4_addr = Ipv4Addr::new(
            *sin_addr.S_addr() as u8,
            (*sin_addr.S_addr() >> 8) as u8,
            (*sin_addr.S_addr() >> 16) as u8,
            (*sin_addr.S_addr() >> 24) as u8,
        );

        SocketAddrV4::new(v4_addr, 0)
    }
}

unsafe fn v6_socket_from_adapter(unicast_addr: &IpAdapterUnicastAddress) -> SocketAddrV6 {
    unsafe {
        let socket_addr = &unicast_addr.address;

        let sock_addr6: *const SOCKADDR_IN6 = socket_addr.lpSockaddr as *const SOCKADDR_IN6;
        let in6_addr: SOCKADDR_IN6 = *sock_addr6;

        let v6_addr = (*in6_addr.sin6_addr.u.Byte()).into();

        SocketAddrV6::new(
            v6_addr,
            0,
            in6_addr.sin6_flowinfo,
            *in6_addr.u.sin6_scope_id(),
        )
    }
}

unsafe fn local_ifaces_with_buffer(buffer: &mut Vec<u8>) -> io::Result<()> {
    unsafe {
        let mut length = buffer.capacity() as u32;

        let ret_code = GetAdaptersAddresses(
            AF_UNSPEC as u32,
            0,
            ptr::null_mut(),
            buffer.as_mut_ptr(),
            &mut length,
        );
        match ret_code {
            ERROR_SUCCESS => Ok(()),
            ERROR_ADDRESS_NOT_ASSOCIATED => Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "An address has not yet been associated with the network endpoint.",
            )),
            ERROR_BUFFER_OVERFLOW => {
                buffer.reserve_exact(length as usize);

                local_ifaces_with_buffer(buffer)
            }
            ERROR_INVALID_PARAMETER => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "One of the parameters is invalid.",
            )),
            ERROR_NOT_ENOUGH_MEMORY => Err(io::Error::other(
                "Insufficient memory resources are available to complete the operation.",
            )),
            ERROR_NO_DATA => Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "No addresses were found for the requested parameters.",
            )),
            _ => Err(io::Error::other("Some Other Error Occurred.")),
        }
    }
}

unsafe fn map_adapter_addresses(mut adapter_addr: *const IpAdapterAddresses) -> Vec<Interface> {
    unsafe {
        let mut adapter_addresses = Vec::new();

        while !adapter_addr.is_null() {
            let curr_adapter_addr = &*adapter_addr;

            let mut unicast_addr = curr_adapter_addr.all.first_unicast_address;
            while !unicast_addr.is_null() {
                let curr_unicast_addr = &*unicast_addr;

                // For some reason, some IpDadState::IpDadStateDeprecated addresses are return
                // These contain BOGUS interface indices and will cause problesm if used
                if curr_unicast_addr.dad_state != IpDadState::Deprecated {
                    if is_ipv4_enabled(curr_unicast_addr) {
                        adapter_addresses.push(Interface {
                            name: "".to_string(),
                            kind: Kind::Ipv4,
                            addr: Some(SocketAddr::V4(v4_socket_from_adapter(curr_unicast_addr))),
                            mask: None,
                            hop: None,
                        });
                    } else if is_ipv6_enabled(curr_unicast_addr) {
                        let mut v6_sock = v6_socket_from_adapter(curr_unicast_addr);
                        // Make sure the scope id is set for ALL interfaces, not just link-local
                        v6_sock.set_scope_id(curr_adapter_addr.xp.ipv6_if_index);
                        adapter_addresses.push(Interface {
                            name: "".to_string(),
                            kind: Kind::Ipv6,
                            addr: Some(SocketAddr::V6(v6_sock)),
                            mask: None,
                            hop: None,
                        });
                    }
                }

                unicast_addr = curr_unicast_addr.next;
            }

            adapter_addr = curr_adapter_addr.all.next;
        }

        adapter_addresses
    }
}

/// Query the local system for all interface addresses.
pub fn ifaces() -> Result<Vec<Interface>, ::std::io::Error> {
    let mut adapters_list = Vec::with_capacity(PREALLOC_ADAPTERS_LEN);
    unsafe {
        local_ifaces_with_buffer(&mut adapters_list)?;

        Ok(map_adapter_addresses(
            adapters_list.as_ptr() as *const IpAdapterAddresses
        ))
    }
}

unsafe fn is_ipv4_enabled(unicast_addr: &IpAdapterUnicastAddress) -> bool {
    unsafe {
        if unicast_addr.length != 0 {
            let socket_addr = &unicast_addr.address;
            let sa_family = (*socket_addr.lpSockaddr).sa_family;

            sa_family == AF_INET as u16
        } else {
            false
        }
    }
}

unsafe fn is_ipv6_enabled(unicast_addr: &IpAdapterUnicastAddress) -> bool {
    unsafe {
        if unicast_addr.length != 0 {
            let socket_addr = &unicast_addr.address;
            let sa_family = (*socket_addr.lpSockaddr).sa_family;

            sa_family == AF_INET6 as u16
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn convert_ipv6_address(ip: Ipv6Addr, scope_id: u32, flowinfo: u32) -> SocketAddrV6 {
        // The Windows structure stores IPv6 addresses as network-order bytes.
        let mut socket: SOCKADDR_IN6 = unsafe { mem::zeroed() };
        socket.sin6_family = AF_INET6 as u16;
        socket.sin6_flowinfo = flowinfo;
        unsafe {
            *socket.sin6_addr.u.Byte_mut() = ip.octets();
            *socket.u.sin6_scope_id_mut() = scope_id;
        }

        let adapter = IpAdapterUnicastAddress {
            address: SOCKET_ADDRESS {
                lpSockaddr: (&mut socket as *mut SOCKADDR_IN6).cast(),
                iSockaddrLength: mem::size_of::<SOCKADDR_IN6>() as i32,
            },
            // All enum fields have a valid zero discriminant; unused pointers
            // remain null. The conversion only reads the address field.
            ..unsafe { mem::zeroed() }
        };

        // The backing socket stays alive throughout the actual conversion.
        unsafe { v6_socket_from_adapter(&adapter) }
    }

    #[test]
    fn ipv6_loopback_preserves_network_byte_order() {
        let result = convert_ipv6_address(Ipv6Addr::LOCALHOST, 0, 0);

        assert_eq!(*result.ip(), Ipv6Addr::LOCALHOST);
        assert!(result.ip().is_loopback());
        assert_eq!(result.port(), 0);
    }

    #[test]
    fn ipv6_documentation_address_preserves_bytes_scope_and_flowinfo() {
        let ip = Ipv6Addr::new(
            0x2001, 0x0db8, 0x0102, 0x0304, 0x0506, 0x0708, 0x090a, 0x0b0c,
        );
        let result = convert_ipv6_address(ip, 42, 0x1234);

        assert_eq!(*result.ip(), ip);
        assert_eq!(result.port(), 0);
        assert_eq!(result.scope_id(), 42);
        assert_eq!(result.flowinfo(), 0x1234);
    }
}
