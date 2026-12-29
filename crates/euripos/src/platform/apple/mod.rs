//! macOS and iOS: connections through Network.framework's `nw_connection`,
//! the network from its path monitor, HTTPS records through dnssd, and the
//! proxy from `CFNetwork`'s system settings.
//!
//! See docs/adr/0003-apple-network-framework.md,
//! docs/design/network-context.md, "Apple monitor", and
//! docs/design/https-svcb.md.

mod connection;
mod dnssd;
mod ffi;
mod path;
mod proxy;

use std::io;
use std::sync::OnceLock;

#[cfg(test)]
pub(crate) use connection::block_until_close_is_delivered;
pub(crate) use connection::{Stream, connect, connection_path, round_trip_time};
pub(crate) use dnssd::query_https;
pub(crate) use path::network_source;

/// The routes the system proxy settings give a request to `host` on
/// `port`, over TLS when `tls`: `CFNetwork`'s choice for the origin, with a
/// PAC script's list where the settings name one. Read for each request on
/// a blocking thread, as a script may take a while to fetch and run.
pub(crate) async fn proxy_routes(
    tls: bool,
    host: &str,
    port: u16,
) -> Result<Vec<Option<crate::proxy::Hop>>, crate::Error> {
    let host = host.to_owned();
    tokio::task::spawn_blocking(move || proxy::routes(tls, &host, port))
        .await
        .map_err(|error| crate::Error::with_source(crate::ErrorKind::Connect, error))?
}

/// Run `call` with an autorelease pool on this thread, which releases what
/// the frameworks autorelease in it, also where it panics. tokio's threads
/// have no pool of their own, so without one such an object stays until its
/// thread ends (docs/design/network-context.md, "Apple monitor").
///
/// `call` returns nothing it borrowed from a framework: the pool may have been
/// all that kept it. An object it owns outlives the pool.
fn with_autorelease_pool<T>(call: impl FnOnce() -> T) -> T {
    /// Pops the pool it was pushed as, once.
    struct Pool(*mut std::ffi::c_void);
    impl Drop for Pool {
        fn drop(&mut self) {
            // SAFETY: the pool was pushed below on this thread, which the
            // guard never leaves, and those pushed since are popped: each is
            // held by a call of this function that has returned or unwound.
            unsafe { ffi::objc_autoreleasePoolPop(self.0) }
        }
    }
    // SAFETY: may be called on any thread; the guard pops the pool.
    let _pool = Pool(unsafe { ffi::objc_autoreleasePoolPush() });
    call()
}

/// An owned reference to a Network.framework object, released on drop.
struct Owned(ffi::nw_object_t);

// SAFETY: Network.framework objects are reference counted atomically, and
// the calls made on them here are documented as callable from any thread.
unsafe impl Send for Owned {}
// SAFETY: as above; nothing here mutates the object through `&Owned`
// except through Network.framework calls, which synchronise themselves.
unsafe impl Sync for Owned {}

impl Owned {
    /// Takes ownership of `object`, which a `_create` call returned. `None`
    /// where it is null.
    fn new(object: ffi::nw_object_t) -> Option<Self> {
        (!object.is_null()).then_some(Self(object))
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: `self` holds one reference, released once.
        unsafe { ffi::nw_release(self.0) }
    }
}

/// The serial dispatch queue every connection and the path monitor deliver
/// their callbacks on. Each callback only records what it was given and
/// wakes a task, so one queue serves the process.
fn queue() -> ffi::dispatch_queue_t {
    struct Queue(ffi::dispatch_queue_t);
    // SAFETY: a dispatch queue may be used from any thread.
    unsafe impl Send for Queue {}
    // SAFETY: as above.
    unsafe impl Sync for Queue {}
    static QUEUE: OnceLock<Queue> = OnceLock::new();
    QUEUE
        .get_or_init(|| {
            // SAFETY: the label is a NUL-terminated string; a null attribute
            // makes a serial queue. It is never released: it lives as long
            // as the process.
            Queue(unsafe {
                ffi::dispatch_queue_create(c"euripos.network".as_ptr(), std::ptr::null_mut())
            })
        })
        .0
}

/// What a Network.framework error says, kept so it can be reported to every
/// operation it fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NwError {
    domain: u32,
    code: i32,
}

impl NwError {
    /// The error `error` holds, or `None` where it is null.
    ///
    /// # Safety
    ///
    /// `error` is null or a live `nw_error_t`.
    unsafe fn from_raw(error: ffi::nw_error_t) -> Option<Self> {
        if error.is_null() {
            return None;
        }
        // SAFETY: `error` is a live `nw_error_t`, per the contract.
        unsafe {
            Some(Self {
                domain: ffi::nw_error_get_error_domain(error),
                code: ffi::nw_error_get_error_code(error),
            })
        }
    }

    /// A POSIX error.
    fn posix(code: i32) -> Self {
        Self {
            domain: ffi::NW_ERROR_DOMAIN_POSIX,
            code,
        }
    }

    fn to_io(self) -> io::Error {
        match self.domain {
            ffi::NW_ERROR_DOMAIN_POSIX => io::Error::from_raw_os_error(self.code),
            ffi::NW_ERROR_DOMAIN_DNS => io::Error::other(format!(
                "name resolution failed (DNSServiceErrorType {})",
                self.code
            )),
            domain => io::Error::other(format!("network error {} in domain {domain}", self.code)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::time::Instant;

    use super::{NwError, ffi};

    #[test]
    fn errors_keep_their_posix_code_and_name_the_others() {
        let refused = NwError::posix(libc::ECONNREFUSED).to_io();
        assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
        let dns = NwError {
            domain: ffi::NW_ERROR_DOMAIN_DNS,
            code: -65554,
        }
        .to_io();
        assert!(dns.to_string().contains("-65554"), "{dns}");
    }

    // What a request pays to have the proxy settings read (docs/baseline.md,
    // "Work done for each request"). Nothing is asserted of the time: it is
    // printed, past the harness's capture, for a person to read.
    #[tokio::test]
    async fn the_time_to_ask_for_the_proxy_is_printed() {
        const TIMES: u32 = 200;
        let ask = || super::proxy_routes(true, "example.com", 443);
        // The first may load what the framework needs.
        ask().await.expect("the settings are usable");
        let start = Instant::now();
        for _ in 0..TIMES {
            ask().await.expect("the settings are usable");
        }
        let mean = start.elapsed() / TIMES;
        let line = format!("proxy settings: {mean:?} a request, mean of {TIMES}\n");
        std::io::stderr().write_all(line.as_bytes()).unwrap();
    }

    /// What a call into the frameworks leaves behind on a thread with no
    /// autorelease pool (docs/design/network-context.md, "Apple monitor").
    #[cfg(target_os = "macos")]
    mod pools {
        use std::ffi::{CStr, c_char, c_void};
        use std::io::{self, Read as _, Write as _};
        use std::process::{Command, Stdio};

        use crate::platform::apple::{
            connection, dnssd, network_source, proxy, with_autorelease_pool,
        };

        /// How the Objective-C runtime begins its report of an object
        /// autoreleased with no pool in place.
        const REPORT: &str = "MISSING POOLS";

        #[link(name = "objc")]
        unsafe extern "C" {
            fn objc_getClass(name: *const c_char) -> *mut c_void;
            fn class_createInstance(class: *mut c_void, extra: usize) -> *mut c_void;
            fn objc_autorelease(object: *mut c_void) -> *mut c_void;
        }

        /// What a new process of this test binary prints when it runs the
        /// tests `args` select with the runtime reporting missing pools. The
        /// runtime reads the variable as the process starts. One test runs
        /// at a time, so a report follows the name of the test that caused
        /// it.
        fn run(args: &[&str]) -> String {
            let (mut reader, writer) = io::pipe().unwrap();
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(args)
                .arg("--test-threads=1")
                .env("OBJC_DEBUG_MISSING_POOLS", "YES")
                .stdin(Stdio::null())
                .stdout(writer.try_clone().unwrap())
                .stderr(writer)
                .spawn()
                .unwrap();
            let mut log = Vec::new();
            reader.read_to_end(&mut log).unwrap();
            let log = String::from_utf8_lossy(&log).into_owned();
            assert!(child.wait().unwrap().success(), "{log}");
            log
        }

        /// Autorelease a new object of the class `name`.
        fn autorelease(name: &CStr) {
            // SAFETY: `name` is a class libobjc defines, and the one
            // reference to its new instance is given away.
            unsafe {
                let class = objc_getClass(name.as_ptr());
                assert!(!class.is_null());
                objc_autorelease(class_createInstance(class, 0));
            }
        }

        /// Run `call` on a new thread, which has no pool, and have every
        /// object it leaves autoreleased there reported.
        ///
        /// On arm64 the runtime keeps the object a thread autoreleased last
        /// aside, in case the caller claims it, and reports it only when the
        /// thread's next autorelease or pool moves it on. A thread that ends
        /// first releases it with no report, so a pool is pushed at the end.
        fn on_a_thread_with_no_pool(call: impl FnOnce() + Send + 'static) {
            let thread = std::thread::spawn(move || {
                call();
                with_autorelease_pool(|| ());
            });
            thread.join().unwrap();
        }

        // Shows that the check below can fail, and that a pool ends with its
        // call: the runtime reports the first object and the last, which no
        // pool holds, and neither of those in a pool. A pool that a panic left
        // in place would hold the last one too.
        #[test]
        #[ignore = "leaks two objects; run by no_framework_call_needs_an_autorelease_pool"]
        fn objects_autoreleased_around_a_pool() {
            on_a_thread_with_no_pool(|| {
                autorelease(c"NSObject");
                with_autorelease_pool(|| autorelease(c"NSObject"));
                let unwound = std::panic::catch_unwind(|| {
                    with_autorelease_pool(|| {
                        autorelease(c"NSObject");
                        // As a panic does, without its message.
                        std::panic::resume_unwind(Box::new(()))
                    })
                });
                assert!(unwound.is_err_and(|panic| panic.is::<()>()));
                autorelease(c"NSObject");
            });
        }

        /// Say on a line past the harness's capture that `what` is called next,
        /// and on which thread, as the runtime's reports name theirs. A pool
        /// first has the object set aside reported, under the line of the
        /// call that left it.
        fn calling(what: &str) {
            with_autorelease_pool(|| ());
            // SAFETY: has no requirements.
            let thread = unsafe { libc::pthread_self() };
            let line = format!("calling: {what}, thread {thread:#x}\n");
            io::stderr().write_all(line.as_bytes()).unwrap();
        }

        fn block_on<T>(future: impl Future<Output = T>) -> T {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(future)
        }

        // Tells which call leaves the string that `connect` has a pool for.
        // Nothing is asserted of it: a later macOS may leave none.
        #[test]
        #[ignore = "leaks; run by no_framework_call_needs_an_autorelease_pool"]
        fn a_connection_opened_with_no_pool() {
            on_a_thread_with_no_pool(|| connection::tests::open_with_no_pool(calling));
        }

        // One call or more into each framework, each on a thread where the
        // last object is reported too, and each made twice, which tells what
        // only the first leaves from what every one does. A report from
        // another thread than its `calling` line names is of a framework's own.
        #[test]
        #[ignore = "run by no_framework_call_needs_an_autorelease_pool"]
        fn each_framework_call_on_its_own_thread() {
            let calls: [(&str, fn()); 6] = [
                (
                    "connection",
                    connection::tests::bytes_go_both_ways_and_each_end_sees_the_other_close,
                ),
                ("round-trip time", || {
                    block_on(connection::tests::read_a_round_trip_time(calling));
                }),
                ("DNS query", dnssd::tests::a_query_completes),
                ("path monitor", || {
                    assert!(block_on(network_source()).is_some());
                }),
                (
                    "PAC script",
                    proxy::tests::a_pac_script_at_a_url_is_fetched_and_run,
                ),
                (
                    "proxy settings",
                    proxy::tests::the_host_settings_give_a_route,
                ),
            ];
            for (name, call) in calls {
                on_a_thread_with_no_pool(move || {
                    for time in ["first", "second"] {
                        calling(&format!("{name}, {time} time"));
                        call();
                    }
                });
            }
        }

        // The calls above, then the other tests of this module, which call
        // Network.framework, `CFNetwork` and dnssd as euripos does, on
        // threads with no pool, as tokio's are. Those tests can miss the last
        // object of a thread. The count is printed past the harness's
        // capture, for a person to read.
        #[test]
        fn no_framework_call_needs_an_autorelease_pool() {
            let control = run(&[
                "--ignored",
                "--exact",
                "platform::apple::tests::pools::objects_autoreleased_around_a_pool",
            ]);
            assert_eq!(control.matches(REPORT).count(), 2, "{control}");

            let bare = run(&[
                "--ignored",
                "--exact",
                "platform::apple::tests::pools::a_connection_opened_with_no_pool",
            ]);
            assert!(
                bare.contains("calling: drop the connection to a name"),
                "{bare}"
            );
            for line in bare.lines() {
                if line.contains("calling: ") || line.contains(REPORT) {
                    let line = format!("opened with no pool: {line}\n");
                    io::stderr().write_all(line.as_bytes()).unwrap();
                }
            }

            let mut log = run(&[
                "--ignored",
                "--exact",
                "platform::apple::tests::pools::each_framework_call_on_its_own_thread",
            ]);
            assert!(log.contains("calling: proxy settings"), "{log}");
            log += &run(&["platform::apple::", "--skip", "apple::tests::pools::"]);
            for test in [
                "connection::tests::bytes_go_both_ways_and_each_end_sees_the_other_close",
                "dnssd::tests::a_query_completes",
                "path::tests::the_host_network_is_named_and_its_flags_known",
                "proxy::tests::a_pac_script_at_a_url_is_fetched_and_run",
                "tests::the_time_to_ask_for_the_proxy_is_printed",
            ] {
                assert!(log.contains(test), "{test} did not run: {log}");
            }
            let reports = log.matches(REPORT).count();
            let release = Command::new("sw_vers")
                .arg("-productVersion")
                .output()
                .unwrap();
            let release = String::from_utf8_lossy(&release.stdout);
            let line = format!(
                "missing autorelease pools: {reports} reported, 2 in the control, macOS {}\n",
                release.trim()
            );
            io::stderr().write_all(line.as_bytes()).unwrap();
            assert_eq!(reports, 0, "{log}");
        }
    }
}
