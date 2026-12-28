//! The proxy, through `WinHTTP`: the configuration the facts report, a watch
//! on the settings it is read from, and per-URL resolution of a PAC script
//! or WPAD discovery with `WinHttpGetProxyForUrl`.

use std::ffi::c_void;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, mpsc};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, GlobalFree, HANDLE, HGLOBAL, INVALID_HANDLE_VALUE,
};
use windows::Win32::Networking::WinHttp::{
    ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT, ERROR_WINHTTP_INVALID_URL,
    ERROR_WINHTTP_SCRIPT_EXECUTION_ERROR, ERROR_WINHTTP_UNRECOGNIZED_SCHEME,
    WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_AUTO_DETECT_TYPE_DHCP,
    WINHTTP_AUTO_DETECT_TYPE_DNS_A, WINHTTP_AUTOPROXY_AUTO_DETECT, WINHTTP_AUTOPROXY_CONFIG_URL,
    WINHTTP_AUTOPROXY_OPTIONS, WINHTTP_CURRENT_USER_IE_PROXY_CONFIG, WINHTTP_PROXY_INFO,
    WINHTTP_RESET_NOTIFY_NETWORK_CHANGED, WINHTTP_RESET_OUT_OF_PROC, WinHttpCloseHandle,
    WinHttpGetDefaultProxyConfiguration, WinHttpGetIEProxyConfigForCurrentUser,
    WinHttpGetProxyForUrl, WinHttpOpen, WinHttpResetAutoProxy,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_NOTIFY, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
    REG_NOTIFY_THREAD_AGNOSTIC, RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW,
};
use windows::Win32::System::Threading::{
    CreateEventW, RegisterWaitForSingleObject, UnregisterWaitEx, WT_EXECUTEDEFAULT,
};
use windows::core::{BOOL, HRESULT, HSTRING, PCWSTR, PWSTR, w};

use super::{change, check};
use crate::{NetworkId, ProxyConfig};

/// Where the current user's proxy settings live; `WinHTTP` reads them from
/// here.
const SETTINGS: PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");

/// The proxy configuration now: the current user's, or the machine's `WinHTTP`
/// default where the user has none (a service account). `Unknown` where
/// neither can be read.
pub(super) fn config() -> ProxyConfig {
    current().map_or(ProxyConfig::Unknown, |settings| settings.config())
}

/// The settings that apply now: the current user's, or the machine's
/// `WinHTTP` default where the user has none.
fn current() -> windows::core::Result<User> {
    from_settings(user(), machine)
}

/// The user's settings, as read; `machine` is asked only where the user
/// has none.
fn from_settings<T>(
    user: windows::core::Result<T>,
    machine: impl FnOnce() -> windows::core::Result<T>,
) -> windows::core::Result<T> {
    match user {
        // The binding's error carries the HRESULT the Win32 code maps to,
        // not the code itself.
        Err(error) if error.code() == HRESULT::from_win32(ERROR_FILE_NOT_FOUND.0) => machine(),
        user => user,
    }
}

/// Proxy settings, as `WinHTTP` reads them: the current user's, or the
/// machine's, which have no automatic configuration.
#[derive(Debug, Default)]
struct User {
    auto_detect: bool,
    script: Option<String>,
    /// The fixed proxy list: `host:port`, or `scheme=host:port` entries.
    proxy: Option<String>,
    /// The hosts the fixed proxy does not carry.
    bypass: Option<String>,
}

impl User {
    /// A PAC script or WPAD discovery is automatic, and wins over a fixed
    /// proxy, as it does in `WinHTTP` and the browsers.
    fn config(&self) -> ProxyConfig {
        if self.auto_detect || self.script.is_some() {
            ProxyConfig::Automatic
        } else if self.proxy.is_some() {
            ProxyConfig::Manual
        } else {
            ProxyConfig::Direct
        }
    }

    /// The automatic configuration, where there is one.
    fn auto(&self) -> Option<Auto> {
        (self.auto_detect || self.script.is_some()).then(|| Auto {
            detect: self.auto_detect,
            script: self.script.clone(),
        })
    }

    /// The fixed proxy for a request to `host` on `port`, over TLS when
    /// `tls`: the list's entry for the request's scheme, or else its entry
    /// for every scheme, or else its SOCKS proxy, unless the bypass list
    /// names the host. `None` where the request goes direct.
    fn fixed(&self, tls: bool, host: &str, port: u16) -> Option<String> {
        let proxy = for_scheme(self.proxy.as_deref()?, tls)?;
        (!bypassed(self.bypass.as_deref().unwrap_or_default(), host, port)).then_some(proxy)
    }

    /// The routes for a request to `host` on `port`, over TLS when `tls`:
    /// those `resolve` finds by the automatic configuration for the origin's
    /// URL, or else the fixed proxy's.
    fn routes(
        &self,
        tls: bool,
        host: &str,
        port: u16,
        resolve: impl FnOnce(&str, &Auto) -> Vec<Hop>,
    ) -> Result<Vec<Option<crate::proxy::Hop>>, crate::Error> {
        if let Some(auto) = self.auto() {
            let url = format!(
                "{}://{}/",
                if tls { "https" } else { "http" },
                crate::proxy::Hop::authority(host, port)
            );
            let hops = resolve(&url, &auto);
            if !hops.is_empty() {
                return crate::proxy::platform_routes(hops.iter().map(|hop| match hop {
                    Hop::Direct => None,
                    Hop::Proxy(address) => Some(address.as_str()),
                }));
            }
        }
        crate::proxy::platform_routes([self.fixed(tls, host, port).as_deref()])
    }
}

fn user() -> windows::core::Result<User> {
    let mut raw = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default();
    // SAFETY: `raw` is written by the call; its strings are `WinHTTP`'s, and
    // each is taken (and freed) once below.
    let result = unsafe { WinHttpGetIEProxyConfigForCurrentUser(&raw mut raw) };
    // SAFETY: as above, on success and failure alike.
    let (script, proxy, bypass) = unsafe {
        (
            take(raw.lpszAutoConfigUrl),
            take(raw.lpszProxy),
            take(raw.lpszProxyBypass),
        )
    };
    result?;
    Ok(User {
        auto_detect: raw.fAutoDetect.as_bool(),
        script,
        proxy,
        bypass,
    })
}

fn machine() -> windows::core::Result<User> {
    let mut raw = WINHTTP_PROXY_INFO::default();
    // SAFETY: `raw` is written by the call; its strings are taken once.
    let result = unsafe { WinHttpGetDefaultProxyConfiguration(&raw mut raw) };
    // SAFETY: as above.
    let (proxy, bypass) = unsafe { (take(raw.lpszProxy), take(raw.lpszProxyBypass)) };
    result?;
    Ok(if raw.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY {
        User {
            proxy,
            bypass,
            ..User::default()
        }
    } else {
        User::default()
    })
}

/// The entry of a `WinHTTP` proxy list, entries separated by `;` or
/// whitespace, that carries `http` requests, or `https` ones when `tls`:
/// the first `scheme=` entry for that scheme, or else the first entry with
/// no scheme, or else the `socks=` entry, which carries every scheme that
/// has no proxy of its own. A list that names other schemes only (`ftp=`)
/// has none.
fn for_scheme(list: &str, tls: bool) -> Option<String> {
    let scheme = if tls { "https" } else { "http" };
    let entries = || {
        list.split(|c: char| c == ';' || c.is_whitespace())
            .filter(|entry| !entry.is_empty())
    };
    let named = |scheme: &str| {
        entries().find(|entry| {
            entry
                .split_once('=')
                .is_some_and(|(name, _)| name.eq_ignore_ascii_case(scheme))
        })
    };
    named(scheme)
        .or_else(|| entries().find(|entry| !entry.contains('=')))
        .or_else(|| named("socks"))
        .map(address)
}

/// The proxy that `entry` of a `WinHTTP` proxy list names, `host:port` or
/// `scheme=host:port`. One named by `socks=` is given the `socks` scheme, so
/// the proxy path can tell it from an `http` proxy.
fn address(entry: &str) -> String {
    match entry.split_once('=') {
        Some((name, address)) if name.eq_ignore_ascii_case("socks") => {
            let address = address.split_once("://").map_or(address, |(_, rest)| rest);
            format!("socks://{address}")
        }
        Some((_, address)) => address.to_owned(),
        None => entry.to_owned(),
    }
}

/// Whether a `WinHTTP` bypass list, entries separated by `;` or whitespace,
/// names `host` on `port`: an entry is a host pattern in which `*` matches
/// any run of characters, optionally with a scheme before it and a port
/// after it; `<local>` names every host without a dot. Loopback is bypassed
/// unless the list holds `<-loopback>`, as in Windows' own stack.
fn bypassed(list: &str, host: &str, port: u16) -> bool {
    let entries = || {
        list.split(|c: char| c == ';' || c.is_whitespace())
            .filter(|entry| !entry.is_empty())
    };
    let address = host.parse::<IpAddr>().ok();
    let loopback = host.eq_ignore_ascii_case("localhost")
        || address.is_some_and(|address| address.is_loopback());
    if loopback && !entries().any(|entry| entry.eq_ignore_ascii_case("<-loopback>")) {
        return true;
    }
    let authority = crate::proxy::Hop::authority(host, port);
    entries().any(|entry| {
        if entry.eq_ignore_ascii_case("<local>") {
            return address.is_none() && !host.contains('.');
        }
        let pattern = entry.split_once("://").map_or(entry, |(_, rest)| rest);
        let pattern = pattern.strip_suffix('/').unwrap_or(pattern);
        crate::proxy::wildcard(pattern, host)
            || crate::proxy::wildcard(pattern, &format!("[{host}]"))
            || crate::proxy::wildcard(pattern, &authority)
    })
}

/// The string `WinHTTP` allocated at `string`, freed; `None` where it is null
/// or empty.
///
/// # Safety
///
/// `string` is null or a string `WinHTTP` allocated with `GlobalAlloc`, not
/// yet freed, and not used after this call.
unsafe fn take(string: PWSTR) -> Option<String> {
    if string.is_null() {
        return None;
    }
    // SAFETY: the caller's contract: a live, NUL-terminated string.
    let text = unsafe { string.to_string() }.ok();
    // SAFETY: the caller's contract; `GlobalFree` reports success as an
    // error in this binding (it returns null), so its result is ignored.
    let _ = unsafe { GlobalFree(Some(HGLOBAL(string.0.cast()))) };
    text.filter(|text| !text.trim().is_empty())
}

/// A watch on the current user's proxy settings: every change under
/// [`SETTINGS`] wakes the [`Notify`] it was opened with.
pub(super) struct Watch {
    wait: HANDLE,
    /// The key and event the wait callback re-arms the notification with,
    /// from [`Box::into_raw`]; released on drop, once the callback cannot
    /// run.
    context: *mut WatchContext,
}

struct WatchContext {
    key: HKEY,
    event: HANDLE,
    notify: Arc<Notify>,
}

impl Watch {
    /// Watch [`SETTINGS`], waking `notify` on each change.
    pub(super) fn open(notify: &Arc<Notify>) -> io::Result<Self> {
        Self::open_at(SETTINGS, notify)
    }

    /// Watch `path` under `HKEY_CURRENT_USER`.
    fn open_at(path: PCWSTR, notify: &Arc<Notify>) -> io::Result<Self> {
        let mut key = HKEY::default();
        // SAFETY: `path` is a NUL-terminated literal; `key` is written by
        // the call.
        check(unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path, None, KEY_NOTIFY, &raw mut key) })?;
        // An auto-reset event, so each change wakes the wait once.
        // SAFETY: no attributes and no name.
        let event = match unsafe { CreateEventW(None, false, false, PCWSTR::null()) } {
            Ok(event) => event,
            Err(error) => {
                // SAFETY: `key` was opened above and is not used again.
                let _ = unsafe { RegCloseKey(key) };
                return Err(error.into());
            }
        };
        let context = Box::into_raw(Box::new(WatchContext {
            key,
            event,
            notify: Arc::clone(notify),
        }));
        let mut watch = Self {
            wait: HANDLE::default(),
            context,
        };
        // SAFETY: `context` is live until `drop`, which unregisters the wait
        // and waits for its callback before releasing it.
        unsafe {
            arm(&*context)?;
            RegisterWaitForSingleObject(
                &raw mut watch.wait,
                event,
                Some(on_change),
                Some(context.cast_const().cast::<c_void>()),
                u32::MAX,
                WT_EXECUTEDEFAULT,
            )?;
        }
        Ok(watch)
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: `wait` is null or the registration this value made;
        // `UnregisterWaitEx` with `INVALID_HANDLE_VALUE` returns once its
        // callback is not running, so `context` is released after its last
        // use, and its key and event are closed once.
        unsafe {
            if !self.wait.is_invalid() {
                let _ = UnregisterWaitEx(self.wait, Some(INVALID_HANDLE_VALUE));
            }
            let context = Box::from_raw(self.context);
            let _ = RegCloseKey(context.key);
            let _ = CloseHandle(context.event);
        }
    }
}

/// Ask for the next change under the watched key to signal the event.
///
/// # Safety
///
/// `context`'s key and event are open.
unsafe fn arm(context: &WatchContext) -> io::Result<()> {
    let filter = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_THREAD_AGNOSTIC;
    // SAFETY: the caller's contract. Thread-agnostic, so the request
    // outlives whichever thread made it.
    check(unsafe { RegNotifyChangeKeyValue(context.key, true, filter, Some(context.event), true) })
}

/// `WAITORTIMERCALLBACK`: the settings changed. Re-arm the notification,
/// which fires once per request, then wake the monitor, so a change made
/// before it reads is never missed.
unsafe extern "system" fn on_change(context: *mut c_void, _timed_out: bool) {
    let context = context.cast_const().cast::<WatchContext>();
    // SAFETY: `context` is the `WatchContext` `Watch::open_at` registered,
    // alive while the wait is.
    unsafe {
        let _ = arm(&*context);
        change::wake(Arc::as_ptr(&(*context).notify).cast());
    }
}

/// The routes the proxy settings give a request to `host` on `port`, over
/// TLS when `tls`, in the order to try them. Blocks while a PAC script is
/// fetched or run: call it off the runtime's worker threads.
///
/// An automatic configuration is resolved for the request's origin and
/// gives the script's whole list; where it gives none (discovery finds no
/// script, or the script cannot be fetched, fails, or does not answer within
/// [`PAC_WAIT`]), the fixed proxy applies, as in Windows' own stack. A SOCKS proxy fails the request where
/// it is the only route. Settings that cannot be read leave the request
/// direct.
pub(super) fn routes(
    tls: bool,
    host: &str,
    port: u16,
) -> Result<Vec<Option<crate::proxy::Hop>>, crate::Error> {
    let Ok(settings) = current() else {
        return Ok(vec![None]);
    };
    settings.routes(tls, host, port, |url, auto| {
        let network =
            crate::monitor::NetworkMonitor::global().and_then(|monitor| monitor.facts().network);
        resolver().map_or_else(Vec::new, |resolver| resolver.resolve(url, auto, network))
    })
}

/// The process's resolver, opened on first use; `None` where `WinHTTP`
/// cannot open a session.
fn resolver() -> Option<&'static Resolver> {
    static RESOLVER: OnceLock<Option<Resolver>> = OnceLock::new();
    RESOLVER
        .get_or_init(|| Session::open().ok().map(Resolver::new))
        .as_ref()
}

/// Where a request should go, one choice of a PAC script's ordered list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Hop {
    /// Straight to the origin.
    Direct,
    /// Through the proxy at this `host:port`.
    Proxy(String),
}

/// How the proxy for a URL is found automatically: WPAD discovery, a PAC
/// script at a URL, or both, discovery first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Auto {
    pub(crate) detect: bool,
    pub(crate) script: Option<String>,
}

impl Auto {
    /// Where a script may come from, in the order to try them.
    fn sources(&self) -> impl Iterator<Item = Source> {
        let discovery = self.detect.then_some(Source::Discovery);
        let script = self.script.clone().map(Source::Script);
        discovery.into_iter().chain(script)
    }
}

/// One place a PAC script comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    /// WPAD discovery, which finds the network's script.
    Discovery,
    /// This URL.
    Script(String),
}

/// How long one source of a PAC script may take to answer before the request
/// goes on without it. `WinHTTP` itself waits longer than the default total
/// timeout for a server that never answers.
const PAC_WAIT: Duration = Duration::from_secs(5);

// A request that waited for both sources still has its whole connect and TLS
// timeouts left within the default total timeout.
const _: () = assert!(
    2 * PAC_WAIT.as_secs()
        + crate::timeout::DEFAULT_CONNECT.as_secs()
        + crate::timeout::DEFAULT_TLS.as_secs()
        <= crate::timeout::DEFAULT_TOTAL.as_secs()
);

/// How long a source of a PAC script that failed is left out on the same
/// network, so that the requests after it do not each wait for it to fail
/// again.
const FAILED_FOR: Duration = Duration::from_mins(1);

/// Asks one source of a PAC script about a URL; [`Session`] outside tests.
trait Lookup: Send + Sync + 'static {
    /// Discard what is cached of the network so far.
    fn reset(&self);

    /// The hops `source`'s script gives for `url`, in the order to try them.
    /// Blocks while the script is discovered, fetched or run.
    fn ask(&self, url: &str, source: &Source) -> Result<Vec<Hop>, Failure>;
}

/// Why a source gave no hops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// It has no usable script, for any URL, or did not answer in time.
    Source,
    /// Its script failed for the URL it was asked about.
    Url,
}

/// Resolves the proxy for each URL by WPAD discovery or a PAC script. Many
/// requests use it at once, and none waits for another's lookup.
struct Resolver<L = Session> {
    /// Shared, like the memory, with the threads that ask it.
    lookup: Arc<L>,
    /// Locked to read or note a failure and to reset the lookup, never while
    /// a source is asked.
    memory: Arc<Mutex<Memory>>,
    /// How long one source may take: [`PAC_WAIT`] outside tests.
    wait: Duration,
}

/// What the resolver knows of the network it was last asked on.
#[derive(Debug, Default)]
struct Memory {
    network: Option<NetworkId>,
    /// A lookup begun on another network has ended since the last reset, and
    /// may have left that network's script in the cache.
    stale: bool,
    /// The sources that failed, each with the instant from which it is asked
    /// again.
    failed: Vec<(Source, Instant)>,
}

impl Memory {
    /// Turn to `network`. Whether the lookup's cache must be reset, in which
    /// case the failures are forgotten too.
    fn enter(&mut self, network: Option<NetworkId>) -> bool {
        let reset = self.stale || network != self.network;
        if reset {
            *self = Self {
                network,
                ..Self::default()
            };
        }
        reset
    }

    /// Whether `source` failed less than [`FAILED_FOR`] before `now`.
    fn holds(&self, source: &Source, now: Instant) -> bool {
        self.failed
            .iter()
            .any(|(failed, until)| failed == source && now < *until)
    }

    /// Note that a lookup begun on `network` has ended, whether or not its
    /// request still waited for it.
    fn ended(&mut self, network: Option<NetworkId>) {
        self.stale |= network != self.network;
    }

    /// Note at `now` how `source`, asked on `network`, failed, or that it
    /// answered, and drop the failures that have expired. An outcome from
    /// another network says nothing about this one.
    fn record(
        &mut self,
        source: Source,
        network: Option<NetworkId>,
        failure: Option<Failure>,
        now: Instant,
    ) {
        if network != self.network {
            return;
        }
        self.failed
            .retain(|(failed, until)| *failed != source && now < *until);
        if failure == Some(Failure::Source) {
            self.failed.push((source, now + FAILED_FOR));
        }
    }
}

impl<L: Lookup> Resolver<L> {
    fn new(lookup: L) -> Self {
        Self {
            lookup: Arc::new(lookup),
            memory: Arc::default(),
            wait: PAC_WAIT,
        }
    }

    /// The hops for `url` under `auto`, in the order to try them, on
    /// `network`. Blocks while a script is discovered, fetched or run, up to
    /// [`PAC_WAIT`] for each source: call it off the runtime's worker
    /// threads.
    ///
    /// Each source is asked in turn until one answers. Where none does, the
    /// answer is empty: the caller falls back to the fixed proxy, or goes
    /// direct, as `WinHTTP` and the browsers do. A source that failed is not
    /// asked again for [`FAILED_FOR`], or until the network changes. A
    /// network other than the last one asked for also discards what the
    /// session and the `WinHTTP` service cached, so the proxy is re-read on
    /// each network rather than once.
    fn resolve(&self, url: &str, auto: &Auto, network: Option<NetworkId>) -> Vec<Hop> {
        {
            let mut memory = self.memory();
            if memory.enter(network) {
                // Under the lock, so that no request on the new network is
                // answered from the last one's cache.
                self.lookup.reset();
            }
        }
        for source in auto.sources() {
            if self.memory().holds(&source, Instant::now()) {
                continue;
            }
            let answer = self.ask(url, &source, network);
            let failure = answer.as_ref().err().copied();
            self.memory()
                .record(source, network, failure, Instant::now());
            if let Ok(hops) = answer {
                return hops;
            }
        }
        Vec::new()
    }

    /// What `source` answers for `url` within `wait`; one that does not is a
    /// failed source.
    ///
    /// `WinHttpGetProxyForUrl` cannot be cancelled, so it runs on a thread of
    /// its own, which a request that stops waiting leaves behind until
    /// `WinHTTP` gives up. Not one of tokio's blocking threads: a runtime
    /// that shuts down waits for those.
    fn ask(
        &self,
        url: &str,
        source: &Source,
        network: Option<NetworkId>,
    ) -> Result<Vec<Hop>, Failure> {
        let (sender, answer) = mpsc::sync_channel(1);
        let lookup = Arc::clone(&self.lookup);
        let memory = Arc::clone(&self.memory);
        let (url, source) = (url.to_owned(), source.clone());
        let thread = std::thread::Builder::new()
            .name("euripos-proxy".into())
            .spawn(move || {
                let answer = lookup.ask(&url, &source);
                lock(&memory).ended(network);
                // Fails where the request no longer waits.
                let _ = sender.send(answer);
            });
        if thread.is_err() {
            // The process is out of threads, which says nothing about the
            // source.
            return Err(Failure::Url);
        }
        answer
            .recv_timeout(self.wait)
            .unwrap_or(Err(Failure::Source))
    }

    fn memory(&self) -> MutexGuard<'_, Memory> {
        lock(&self.memory)
    }
}

fn lock(memory: &Mutex<Memory>) -> MutexGuard<'_, Memory> {
    memory.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A `WinHTTP` session, which caches the scripts it discovers and fetches.
struct Session(*mut c_void);

// SAFETY: a `WinHTTP` session handle belongs to no thread, and is closed only
// on drop.
unsafe impl Send for Session {}
// SAFETY: `WinHTTP` allows calls on one session from several threads at once,
// and the handle is closed only on drop, when no call can be using it.
unsafe impl Sync for Session {}

impl Session {
    fn open() -> io::Result<Self> {
        // SAFETY: literal strings; the session is closed on drop.
        let session = unsafe {
            WinHttpOpen(
                w!("euripos"),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        };
        if session.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(session))
    }
}

impl Lookup for Session {
    fn reset(&self) {
        // SAFETY: the session is open.
        let _ = unsafe {
            WinHttpResetAutoProxy(
                self.0,
                WINHTTP_RESET_NOTIFY_NETWORK_CHANGED | WINHTTP_RESET_OUT_OF_PROC,
            )
        };
    }

    fn ask(&self, url: &str, source: &Source) -> Result<Vec<Hop>, Failure> {
        // The user's default credentials are never offered to the server
        // the script comes from: WPAD lets whoever answers discovery on the
        // network name that server. A script behind authentication fails
        // to resolve.
        let mut options = WINHTTP_AUTOPROXY_OPTIONS {
            fAutoLogonIfChallenged: BOOL::from(false),
            ..Default::default()
        };
        let script;
        match source {
            Source::Discovery => {
                options.dwFlags = WINHTTP_AUTOPROXY_AUTO_DETECT;
                options.dwAutoDetectFlags =
                    WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
            }
            Source::Script(location) => {
                script = HSTRING::from(location);
                options.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL;
                options.lpszAutoConfigUrl = PCWSTR(script.as_ptr());
            }
        }
        let mut info = WINHTTP_PROXY_INFO::default();
        // SAFETY: the session is open; `options` and the string it points to
        // outlive the call; `info` is written by it and its strings taken
        // once below.
        let result = unsafe {
            WinHttpGetProxyForUrl(self.0, &HSTRING::from(url), &raw mut options, &raw mut info)
        };
        // SAFETY: as above.
        let (proxy, _bypass) = unsafe { (take(info.lpszProxy), take(info.lpszProxyBypass)) };
        match result {
            Ok(()) if info.dwAccessType == WINHTTP_ACCESS_TYPE_NO_PROXY => Ok(vec![Hop::Direct]),
            Ok(()) => Ok(proxy.as_deref().map_or_else(|| vec![Hop::Direct], hops)),
            Err(error) => Err(failure(error.code())),
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: the session is open and not used again.
        let _ = unsafe { WinHttpCloseHandle(self.0) };
    }
}

/// What failed with `code`, an error of `WinHttpGetProxyForUrl`: the script
/// as it ran for the URL, or else finding and fetching the script.
fn failure(code: HRESULT) -> Failure {
    let url = [
        ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT,
        ERROR_WINHTTP_SCRIPT_EXECUTION_ERROR,
        ERROR_WINHTTP_INVALID_URL,
        ERROR_WINHTTP_UNRECOGNIZED_SCHEME,
    ];
    if url.iter().any(|&error| code == HRESULT::from_win32(error)) {
        Failure::Url
    } else {
        Failure::Source
    }
}

/// The hops in a `WinHTTP` proxy list: entries separated by `;` or
/// whitespace, each a proxy ([`address`]) or `DIRECT`.
fn hops(list: &str) -> Vec<Hop> {
    list.split(|c: char| c == ';' || c.is_whitespace())
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            if entry.eq_ignore_ascii_case("DIRECT") {
                Hop::Direct
            } else {
                Hop::Proxy(address(entry))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Condvar, Mutex, mpsc};
    use std::time::{Duration, Instant};

    use tokio::sync::Notify;
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, WIN32_ERROR};
    use windows::Win32::Networking::WinHttp::{
        ERROR_WINHTTP_AUTODETECTION_FAILED, ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT,
        ERROR_WINHTTP_SCRIPT_EXECUTION_ERROR, ERROR_WINHTTP_TIMEOUT,
        ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT,
    };
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_ALL_ACCESS, REG_OPTION_VOLATILE, REG_SZ, RegCloseKey,
        RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW,
    };
    use windows::core::{Error, HRESULT, HSTRING, PCWSTR};

    use super::{
        Auto, FAILED_FOR, Failure, Hop, Lookup, Memory, PAC_WAIT, Resolver, Session, Source, User,
        Watch, bypassed, config, current, failure, for_scheme, from_settings, hops, routes,
    };
    use crate::{NetworkId, ProxyConfig};

    #[test]
    fn user_settings_map_to_the_configuration_they_describe() {
        let user = |auto_detect, script: Option<&str>, proxy: Option<&str>| User {
            auto_detect,
            script: script.map(str::to_owned),
            proxy: proxy.map(str::to_owned),
            bypass: None,
        };
        assert_eq!(user(false, None, None).config(), ProxyConfig::Direct);
        assert_eq!(
            user(false, None, Some("proxy:3128")).config(),
            ProxyConfig::Manual
        );
        assert_eq!(user(true, None, None).config(), ProxyConfig::Automatic);
        assert_eq!(
            user(false, Some("http://wpad/wpad.dat"), Some("proxy:3128")).config(),
            ProxyConfig::Automatic
        );
    }

    // `WinHttpGetIEProxyConfigForCurrentUser` fails with
    // `ERROR_FILE_NOT_FOUND` where the user has no settings (a service
    // account); only then is the machine's configuration read.
    #[test]
    fn a_user_without_settings_falls_back_to_the_machine() {
        let error = |code: WIN32_ERROR| -> Result<ProxyConfig, Error> {
            Err(Error::from_hresult(HRESULT::from_win32(code.0)))
        };
        let machine = || Ok(ProxyConfig::Manual);
        assert_eq!(
            from_settings(error(ERROR_FILE_NOT_FOUND), machine).ok(),
            Some(ProxyConfig::Manual)
        );
        assert_eq!(
            from_settings(error(ERROR_ACCESS_DENIED), machine).ok(),
            None
        );
        assert_eq!(
            from_settings(Ok(ProxyConfig::Direct), machine).ok(),
            Some(ProxyConfig::Direct)
        );
    }

    #[test]
    fn the_fixed_proxy_is_the_entry_for_the_scheme_or_for_every_scheme() {
        let for_scheme = |list, tls| for_scheme(list, tls).unwrap_or_default();
        assert_eq!(for_scheme("proxy:3128", false), "proxy:3128");
        assert_eq!(for_scheme("proxy:3128", true), "proxy:3128");
        let list = "ftp=f:21; http=http://plain:80 https=secure:443;every:8080";
        assert_eq!(for_scheme(list, false), "http://plain:80");
        assert_eq!(for_scheme(list, true), "secure:443");
        assert_eq!(for_scheme("HTTP=plain:80;every:8080", true), "every:8080");
        // A SOCKS proxy carries only what no other entry does.
        let list = "socks=s:1080;http=plain:80";
        assert_eq!(for_scheme(list, false), "plain:80");
        assert_eq!(for_scheme(list, true), "socks://s:1080");
        assert_eq!(for_scheme("socks=s:1080;every:8080", true), "every:8080");
        assert_eq!(for_scheme("SOCKS=http://s:1080", true), "socks://s:1080");
        assert_eq!(for_scheme("ftp=f:21", true), "");
        assert_eq!(for_scheme(" ; ", false), "");
    }

    // A user who sets only a SOCKS proxy must not have traffic sent around
    // it.
    #[test]
    fn a_setting_with_only_a_socks_proxy_fails_the_request() {
        let user = User {
            auto_detect: true,
            proxy: Some("socks=127.0.0.1:1080".into()),
            bypass: Some("*.internal.example".into()),
            ..User::default()
        };
        let routes = |host, hops: &[Hop]| user.routes(true, host, 443, |_, _| hops.to_vec());
        let error = routes("example.com", &[]).expect_err("SOCKS is not supported");
        assert_eq!(error.kind(), crate::ErrorKind::Connect);
        assert_eq!(routes("a.internal.example", &[]).expect("ok"), [None]);
        assert_eq!(routes("example.com", &[Hop::Direct]).expect("ok"), [None]);
        // Nor where a script names nothing else.
        let error = routes("example.com", &hops("socks=127.0.0.1:1080")).expect_err("SOCKS");
        assert_eq!(error.kind(), crate::ErrorKind::Connect);
    }

    #[test]
    fn the_bypass_list_names_patterns_local_names_and_loopback() {
        let list = "*.internal.example; 10.*  <local>;http://exact.example;*:8443";
        assert!(bypassed(list, "api.internal.example", 443));
        assert!(bypassed(list, "API.Internal.Example", 443));
        assert!(!bypassed(list, "internal.example", 443));
        assert!(bypassed(list, "10.1.2.3", 80));
        assert!(bypassed(list, "intranet", 80));
        assert!(!bypassed(list, "example.com", 80));
        assert!(bypassed(list, "exact.example", 80));
        assert!(bypassed(list, "example.com", 8443));
        // Loopback, unless the list takes it back.
        assert!(bypassed("", "localhost", 80));
        assert!(bypassed("", "127.0.0.1", 80));
        assert!(bypassed("", "::1", 80));
        assert!(!bypassed("<-loopback>", "127.0.0.1", 80));
        assert!(!bypassed("<local>;<-loopback>", "::1", 80));
        assert!(bypassed("[2001:db8::1]", "2001:db8::1", 80));
    }

    #[test]
    fn the_fixed_proxy_carries_what_its_bypass_list_does_not_name() {
        let user = User {
            proxy: Some("http=plain:80;https=secure:443".into()),
            bypass: Some("*.internal.example".into()),
            ..User::default()
        };
        assert_eq!(
            user.fixed(false, "example.com", 80),
            Some("plain:80".into())
        );
        assert_eq!(
            user.fixed(true, "example.com", 443),
            Some("secure:443".into())
        );
        assert_eq!(user.fixed(true, "a.internal.example", 443), None);
        assert_eq!(User::default().fixed(true, "example.com", 443), None);
        assert_eq!(user.auto(), None);
        let auto = User {
            auto_detect: true,
            ..User::default()
        };
        assert_eq!(
            auto.auto(),
            Some(Auto {
                detect: true,
                script: None
            })
        );
    }

    // A hosted runner's settings, whatever they are, give a route, or fail
    // as a proxy that cannot be used.
    #[test]
    fn the_host_settings_give_a_route() {
        match routes(true, "example.com", 443) {
            Ok(routes) => assert_ne!(routes, []),
            Err(error) => assert_eq!(error.kind(), crate::ErrorKind::Connect),
        }
        // Loopback is never proxied by a fixed proxy, and a runner with no
        // automatic configuration sends it direct.
        if current().is_ok_and(|settings| settings.auto().is_none()) {
            assert_eq!(routes(false, "127.0.0.1", 80).expect("direct"), [None]);
        }
    }

    #[test]
    fn proxy_lists_parse_in_order() {
        assert_eq!(hops("proxy:3128"), [Hop::Proxy("proxy:3128".into())]);
        assert_eq!(
            hops("a:1; b:2 DIRECT"),
            [
                Hop::Proxy("a:1".into()),
                Hop::Proxy("b:2".into()),
                Hop::Direct
            ]
        );
        assert_eq!(
            hops("http=a:80;https=b:443"),
            [Hop::Proxy("a:80".into()), Hop::Proxy("b:443".into())]
        );
        assert_eq!(
            hops("socks=s:1080 DIRECT"),
            [Hop::Proxy("socks://s:1080".into()), Hop::Direct]
        );
        assert_eq!(hops(" ; "), []);
    }

    // A hosted runner's settings, whatever they are, read as a known
    // configuration, and an automatic one exactly when the resolver finds
    // one to run.
    #[test]
    fn the_host_configuration_reads() {
        let config = config();
        assert_ne!(config, ProxyConfig::Unknown);
        assert_eq!(
            current().expect("readable").auto().is_some(),
            config == ProxyConfig::Automatic
        );
    }

    const URL: &str = "http://example.com/";

    type Answer = Result<Vec<Hop>, Failure>;

    /// A lookup that answers with a function of the source, and notes what
    /// it was asked.
    struct Fake<F> {
        answer: F,
        asked: Mutex<Vec<Source>>,
        resets: Mutex<usize>,
    }

    impl<F: Fn(&Source) -> Answer> Fake<F> {
        fn new(answer: F) -> Self {
            Self {
                answer,
                asked: Mutex::default(),
                resets: Mutex::default(),
            }
        }

        /// The sources asked since the last call.
        fn asked(&self) -> Vec<Source> {
            std::mem::take(&mut self.asked.lock().unwrap())
        }

        /// The resets since the last call.
        fn resets(&self) -> usize {
            std::mem::take(&mut self.resets.lock().unwrap())
        }
    }

    impl<F: Fn(&Source) -> Answer + Send + Sync + 'static> Lookup for Fake<F> {
        fn reset(&self) {
            *self.resets.lock().unwrap() += 1;
        }

        fn ask(&self, _: &str, source: &Source) -> Answer {
            self.asked.lock().unwrap().push(source.clone());
            (self.answer)(source)
        }
    }

    /// Discovery, then the script at a URL, and that script.
    fn both() -> (Auto, Source) {
        let script = "http://pac.example/".to_owned();
        let auto = Auto {
            detect: true,
            script: Some(script.clone()),
        };
        (auto, Source::Script(script))
    }

    #[test]
    fn no_automatic_configuration_gives_no_hops() {
        let resolver = Resolver::new(Fake::new(|_| Ok(vec![Hop::Direct])));
        assert_eq!(resolver.resolve(URL, &Auto::default(), None), []);
        assert_eq!(resolver.lookup.asked(), []);
    }

    // Each lookup answers only once the other has begun, so one that had to
    // wait for the other to end would fail.
    #[test]
    fn parallel_requests_do_not_wait_for_each_others_lookup() {
        let begun = (Mutex::new(0), Condvar::new());
        let resolver = Resolver::new(Fake::new(move |_| {
            let (count, changed) = &begun;
            let mut count = count.lock().unwrap();
            *count += 1;
            changed.notify_all();
            let (_count, wait) = changed
                .wait_timeout_while(count, Duration::from_secs(5), |count| *count < 2)
                .unwrap();
            if wait.timed_out() {
                return Err(Failure::Url);
            }
            Ok(vec![Hop::Direct])
        }));
        let auto = Auto {
            detect: true,
            script: None,
        };
        std::thread::scope(|scope| {
            let requests = [(); 2].map(|()| scope.spawn(|| resolver.resolve(URL, &auto, None)));
            for request in requests {
                assert_eq!(request.join().unwrap(), [Hop::Direct]);
            }
        });
    }

    #[test]
    fn a_failed_source_is_not_asked_again_until_the_network_changes() {
        let (auto, script) = both();
        let proxy = [Hop::Proxy("proxy:3128".into())];
        let hops = proxy.to_vec();
        let resolver = Resolver::new(Fake::new(move |source| match source {
            Source::Discovery => Err(Failure::Source),
            Source::Script(_) => Ok(hops.clone()),
        }));
        let ask = |network: u32| {
            let network = Some(NetworkId::from_key(&network));
            assert_eq!(resolver.resolve(URL, &auto, network), proxy);
            (resolver.lookup.asked(), resolver.lookup.resets())
        };
        let every = vec![Source::Discovery, script.clone()];
        assert_eq!(ask(1), (every.clone(), 1));
        assert_eq!(ask(1), (vec![script.clone()], 0));
        assert_eq!(ask(2), (every, 1));
        assert_eq!(ask(2), (vec![script], 0));
    }

    /// A resolver whose discovery answers `DIRECT` only once the sender is
    /// dropped, long after `wait`, and whose script answers at once with a
    /// proxy.
    fn silent_discovery(
        wait: Duration,
    ) -> (
        Resolver<Fake<impl Fn(&Source) -> Answer + Send + Sync + 'static>>,
        mpsc::Sender<()>,
    ) {
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let mut resolver = Resolver::new(Fake::new(move |source| match source {
            Source::Discovery => {
                let _ = released
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(30));
                Ok(vec![Hop::Direct])
            }
            Source::Script(_) => Ok(vec![Hop::Proxy("proxy:3128".into())]),
        }));
        resolver.wait = wait;
        (resolver, release)
    }

    #[test]
    fn a_source_that_does_not_answer_in_time_gives_way_and_is_left_out() {
        let (auto, script) = both();
        let (resolver, _release) = silent_discovery(Duration::from_secs(1));
        let proxy = [Hop::Proxy("proxy:3128".into())];
        assert_eq!(resolver.resolve(URL, &auto, None), proxy);
        assert_eq!(resolver.lookup.asked(), [Source::Discovery, script.clone()]);
        assert_eq!(resolver.resolve(URL, &auto, None), proxy);
        assert_eq!(resolver.lookup.asked(), [script]);
    }

    // The lookup nobody waits for any more may still cache the script of the
    // network it began on.
    #[test]
    fn an_abandoned_lookup_that_outlives_its_network_resets_the_cache_again() {
        let network = |key: u32| Some(NetworkId::from_key(&key));
        let (resolver, release) = silent_discovery(Duration::from_millis(50));
        let auto = Auto {
            detect: true,
            script: None,
        };
        assert_eq!(resolver.resolve(URL, &auto, network(1)), []);
        assert_eq!(resolver.resolve(URL, &Auto::default(), network(2)), []);
        assert_eq!(resolver.lookup.resets(), 2);
        drop(release);
        let begun = Instant::now();
        while !resolver.memory().stale {
            assert!(begun.elapsed() < Duration::from_secs(10), "never ended");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(resolver.resolve(URL, &Auto::default(), network(2)), []);
        assert_eq!(resolver.lookup.resets(), 1);
    }

    #[test]
    fn a_script_that_fails_for_one_url_is_asked_about_the_next() {
        let (auto, script) = both();
        let resolver = Resolver::new(Fake::new(|_| Err(Failure::Url)));
        for _ in 0..2 {
            assert_eq!(resolver.resolve(URL, &auto, None), []);
            assert_eq!(resolver.lookup.asked(), [Source::Discovery, script.clone()]);
        }
    }

    #[test]
    fn a_remembered_failure_expires_and_an_answer_clears_it() {
        let mut memory = Memory::default();
        let now = Instant::now();
        let source = Source::Discovery;
        memory.record(source.clone(), None, Some(Failure::Source), now);
        assert!(memory.holds(&source, now));
        assert!(memory.holds(&source, now + FAILED_FOR / 2));
        assert!(!memory.holds(&source, now + FAILED_FOR));
        assert!(!memory.holds(&both().1, now));
        memory.record(source.clone(), None, None, now);
        assert!(!memory.holds(&source, now));
    }

    // A lookup the network changed under says nothing about the new network,
    // but may have cached the old one's script after the reset.
    #[test]
    fn a_lookup_that_outlives_its_network_only_resets_the_cache_again() {
        let network = |key: u32| Some(NetworkId::from_key(&key));
        let mut memory = Memory::default();
        assert!(memory.enter(network(1)));
        assert!(memory.enter(network(2)));
        let now = Instant::now();
        memory.ended(network(1));
        memory.record(Source::Discovery, network(1), Some(Failure::Source), now);
        assert!(!memory.holds(&Source::Discovery, now));
        assert!(memory.enter(network(2)));
        assert!(!memory.enter(network(2)));
    }

    #[test]
    fn only_a_failure_of_the_script_itself_is_about_one_url() {
        for (code, expected) in [
            (ERROR_WINHTTP_AUTODETECTION_FAILED, Failure::Source),
            (ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT, Failure::Source),
            (ERROR_WINHTTP_TIMEOUT, Failure::Source),
            (ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT, Failure::Url),
            (ERROR_WINHTTP_SCRIPT_EXECUTION_ERROR, Failure::Url),
        ] {
            assert_eq!(failure(HRESULT::from_win32(code)), expected, "{code}");
        }
    }

    /// Serve `script` as a PAC file to every request, on loopback, for the
    /// rest of the test process.
    fn serve(script: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|read| read > 2) {
                    line.clear();
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{script}",
                    script.len()
                );
            }
        });
        format!("http://{address}/proxy.pac")
    }

    // The issue's PAC evaluation, end to end: `WinHTTP` fetches the script
    // and runs it per URL.
    #[test]
    fn a_pac_script_picks_the_hops_per_url() {
        let script = serve(
            "function FindProxyForURL(url, host) {\n\
             if (host == \"direct.example\") return \"DIRECT\";\n\
             return \"PROXY 127.0.0.1:3128\";\n}\n",
        );
        let auto = Auto {
            detect: false,
            script: Some(script),
        };
        let network = Some(NetworkId::from_key(&1_u32));
        let resolver = Resolver::new(Session::open().unwrap());
        assert_eq!(
            resolver.resolve("http://other.example/", &auto, network),
            [Hop::Proxy("127.0.0.1:3128".into())]
        );
        assert_eq!(
            resolver.resolve("http://direct.example/", &auto, network),
            [Hop::Direct]
        );
        // A new network discards the cached script, and it is fetched again.
        let network = Some(NetworkId::from_key(&2_u32));
        assert_eq!(
            resolver.resolve("http://other.example/", &auto, network),
            [Hop::Proxy("127.0.0.1:3128".into())]
        );
    }

    #[test]
    fn a_pac_script_that_cannot_be_fetched_is_a_failed_source() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = listener.local_addr().unwrap();
        drop(listener);
        let script = Source::Script(format!("http://{closed}/proxy.pac"));
        let session = Session::open().unwrap();
        assert_eq!(session.ask(URL, &script), Err(Failure::Source));
    }

    // The listener's backlog completes the connection, and nothing ever
    // answers the fetch. WinHTTP alone waits over 30 seconds for it on a hosted
    // runner, which is the whole default total timeout.
    #[test]
    fn a_pac_script_that_never_answers_is_waited_for_once() {
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let auto = Auto {
            detect: false,
            script: Some(format!("http://{}/proxy.pac", silent.local_addr().unwrap())),
        };
        let (sender, results) = mpsc::channel();
        std::thread::spawn(move || {
            let resolver = Resolver::new(Session::open().unwrap());
            for url in [URL, "https://other.example/"] {
                let _ = sender.send(resolver.resolve(url, &auto, None));
            }
        });
        let first = results.recv_timeout(3 * PAC_WAIT);
        assert_eq!(first.expect("the wait is bounded"), []);
        // The script is not asked again, so this does not wait for it.
        let second = results.recv_timeout(PAC_WAIT / 2);
        assert_eq!(second.expect("the silence is remembered"), []);
    }

    #[tokio::test]
    async fn a_change_under_the_watched_key_wakes_the_watch() {
        let path = HSTRING::from(format!(r"Software\euripos-test-{}", std::process::id()));
        let mut key = HKEY::default();
        // SAFETY: `key` is written by the call and closed below.
        let created = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                &path,
                None,
                PCWSTR::null(),
                REG_OPTION_VOLATILE,
                KEY_ALL_ACCESS,
                None,
                &raw mut key,
                None,
            )
        };
        super::check(created).unwrap();
        let notify = Arc::new(Notify::new());
        let watch = Watch::open_at(PCWSTR(path.as_ptr()), &notify).unwrap();
        for value in ["one", "two"] {
            let data: Vec<u8> = value
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            // SAFETY: `key` is open; `data` is a NUL-terminated UTF-16 string.
            let set =
                unsafe { RegSetValueExW(key, &HSTRING::from("proxy"), None, REG_SZ, Some(&data)) };
            super::check(set).unwrap();
            // Re-armed after the first change, so the second wakes it too.
            tokio::time::timeout(Duration::from_secs(5), notify.notified())
                .await
                .unwrap();
        }
        drop(watch);
        // SAFETY: `key` is open and not used again.
        unsafe {
            let _ = RegCloseKey(key);
            let _ = RegDeleteTreeW(HKEY_CURRENT_USER, &path);
        }
    }
}
