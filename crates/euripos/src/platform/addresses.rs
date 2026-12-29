//! The addresses of a name in one family, through `getaddrinfo` on Linux and
//! Android, so that `/etc/hosts`, mDNS and whatever else the system resolves
//! names with hold. See docs/design/happy-eyeballs.md.

use std::ffi::{CStr, CString};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::ptr;
use std::sync::Arc;

use super::race::Family;

/// The addresses of `name` in `family`, in the order the system prefers them,
/// each with port 0. Dropping the future does not stop the lookup, which
/// holds a thread of the runtime's blocking pool until it ends.
pub(super) async fn addresses(name: Arc<str>, family: Family) -> io::Result<Vec<SocketAddr>> {
    tokio::task::spawn_blocking(move || lookup(&name, family))
        .await
        .map_err(io::Error::other)?
}

fn lookup(name: &str, family: Family) -> io::Result<Vec<SocketAddr>> {
    let name = CString::new(name)?;
    let hints = libc::addrinfo {
        ai_family: match family {
            Family::V6 => libc::AF_INET6,
            Family::V4 => libc::AF_INET,
        },
        ai_socktype: libc::SOCK_STREAM,
        // SAFETY: zero is a value of every field: integers and null pointers.
        ..unsafe { std::mem::zeroed() }
    };
    let mut list = ptr::null_mut();
    // SAFETY: `name` is NUL-terminated and, with `hints`, outlives the call,
    // which writes `list` only where it succeeds.
    let status =
        unsafe { libc::getaddrinfo(name.as_ptr(), ptr::null(), &raw const hints, &raw mut list) };
    if status == libc::EAI_SYSTEM {
        return Err(io::Error::last_os_error());
    }
    if status != 0 {
        // SAFETY: it returns a static NUL-terminated string for any status.
        let reason = unsafe { CStr::from_ptr(libc::gai_strerror(status)) };
        return Err(io::Error::other(reason.to_string_lossy()));
    }
    let list = List(list);
    let mut addresses = Vec::new();
    let mut next = list.0;
    // SAFETY: each entry is null or one of `list`, which is not freed yet.
    while let Some(entry) = unsafe { next.as_ref() } {
        // SAFETY: `ai_addr` is a socket address of the family it names.
        addresses.extend(unsafe { address(entry.ai_addr) });
        next = entry.ai_next;
    }
    Ok(addresses)
}

/// The list `getaddrinfo` returned.
struct List(*mut libc::addrinfo);

impl Drop for List {
    fn drop(&mut self) {
        // SAFETY: the list is `getaddrinfo`'s and is freed once, here.
        unsafe { libc::freeaddrinfo(self.0) };
    }
}

/// `address` with port 0; `None` where it is null or of another family.
///
/// # Safety
///
/// `address` is null or points to a socket address of the family it names.
unsafe fn address(address: *const libc::sockaddr) -> Option<SocketAddr> {
    // SAFETY: the caller's contract; every socket address starts so.
    let family = unsafe { address.as_ref()? }.sa_family;
    match libc::c_int::from(family) {
        libc::AF_INET => {
            // SAFETY: the caller's contract, by the family.
            let v4 = unsafe { address.cast::<libc::sockaddr_in>().read_unaligned() };
            let ip = Ipv4Addr::from(v4.sin_addr.s_addr.to_ne_bytes());
            Some(SocketAddrV4::new(ip, 0).into())
        }
        libc::AF_INET6 => {
            // SAFETY: the caller's contract, by the family.
            let v6 = unsafe { address.cast::<libc::sockaddr_in6>().read_unaligned() };
            let ip = Ipv6Addr::from(v6.sin6_addr.s6_addr);
            Some(SocketAddrV6::new(ip, 0, 0, v6.sin6_scope_id).into())
        }
        _ => None,
    }
}
