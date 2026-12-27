//! The system's own proxy settings decide a request's route: a proxy and a
//! bypass list configured on the machine, through `networksetup` on macOS and
//! the user's registry on Windows, apply from the next request.
//!
//! The test changes the settings of the machine it runs on, so it is ignored
//! by default, runs only on a GitHub-hosted runner, and has no other test
//! beside it. `mise run test:system-proxy` runs it, in a CI step of its own.
#![cfg(any(target_os = "macos", target_os = "windows"))]

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::process::Command;
use std::time::{Duration, Instant};

use euripos::http::Request;
use euripos::{Body, Client};

/// Bounds the wait for a change of the settings to reach a request. The first
/// request on Windows may also wait for proxy discovery to fail.
const BOUND: Duration = Duration::from_mins(3);

/// What the proxy answers every request.
const VIA_PROXY: &str = "via proxy";

/// Hosts that never resolve (RFC 6761), so only the proxy can answer for them.
const PROXIED: &str = "proxied.invalid";
const BYPASSED: &str = "bypassed.invalid";

#[tokio::test]
#[ignore = "changes this machine's proxy settings; `mise run test:system-proxy` on a hosted runner"]
async fn the_configured_proxy_carries_what_the_bypass_list_does_not_name() {
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted"),
        "this changes the machine's proxy settings, so it runs only on a hosted runner"
    );
    let proxy = proxy();
    let client = Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .total_timeout(Duration::from_mins(1))
        .build();
    let settings = system::Settings::borrow();

    settings.set(proxy, None);
    until(&client, PROXIED, true).await;
    // Nothing but the list keeps this host from the proxy.
    until(&client, BYPASSED, true).await;

    settings.set(proxy, Some(BYPASSED));
    until(&client, BYPASSED, false).await;
    until(&client, PROXIED, true).await;

    drop(settings);
    until(&client, PROXIED, false).await;
}

/// Request `host` until the proxy answers for it, or until it does not.
async fn until(client: &Client, host: &str, proxied: bool) {
    let start = Instant::now();
    loop {
        let answer = get(client, host).await;
        if (answer.as_deref() == Ok(VIA_PROXY)) == proxied {
            return;
        }
        assert!(
            start.elapsed() < BOUND,
            "{host} is to be proxied: {proxied}; the last answer: {answer:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The body `host` answers with, or why there is none.
async fn get(client: &Client, host: &str) -> Result<String, String> {
    let request = Request::get(format!("http://{host}/"))
        .body(Body::empty())
        .expect("a valid request");
    let response = client
        .send(request)
        .await
        .map_err(|error| format!("{error:?}"))?;
    let body = response.into_body().text().await;
    body.map_err(|error| format!("{error:?}"))
}

/// Starts a proxy on loopback that answers every request itself, for the rest
/// of the test process.
fn proxy() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            // The settings are the machine's, so another program may connect
            // and say nothing.
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().expect("a second handle"));
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|read| read > 2) {
                    line.clear();
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{VIA_PROXY}",
                    VIA_PROXY.len()
                );
            });
        }
    });
    address
}

/// The output of `program` with `arguments`, which is to succeed.
fn run(program: &str, arguments: &[&str]) -> String {
    let output = Command::new(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{program} does not start: {error}"));
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{program} {arguments:?}: {}\n{text}{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    text
}

/// The proxy settings of the network service that traffic leaves through.
#[cfg(target_os = "macos")]
mod system {
    use std::net::SocketAddr;

    use super::run;

    /// What `networksetup` takes for no domains at all.
    const NONE: &str = "Empty";

    /// The settings as they were, put back on drop.
    pub(crate) struct Settings {
        service: String,
        /// The address kept in the settings while the proxy is off.
        web: Option<(String, String)>,
        bypass: Vec<String>,
    }

    impl Settings {
        pub(crate) fn borrow() -> Self {
            let service = service();
            let web = run("networksetup", &["-getwebproxy", &service]);
            let field = |name: &str| {
                web.lines()
                    .find_map(|line| line.strip_prefix(name))
                    .map(|value| value.trim().to_owned())
                    .unwrap_or_default()
            };
            assert_eq!(field("Enabled:"), "No", "a proxy is in use:\n{web}");
            let (server, port) = (field("Server:"), field("Port:"));
            let bypass = run("networksetup", &["-getproxybypassdomains", &service]);
            Self {
                service,
                web: (!server.is_empty()).then_some((server, port)),
                // One on each line, or a sentence that says there are none.
                bypass: bypass
                    .lines()
                    .filter(|line| !line.is_empty() && !line.contains(' '))
                    .map(str::to_owned)
                    .collect(),
            }
        }

        pub(crate) fn set(&self, proxy: SocketAddr, bypass: Option<&str>) {
            self.change("-setproxybypassdomains", &[bypass.unwrap_or(NONE)]);
            let (host, port) = (proxy.ip().to_string(), proxy.port().to_string());
            self.change("-setwebproxy", &[&host, &port]);
        }

        fn change(&self, setting: &str, values: &[&str]) {
            let arguments = ["-n", "networksetup", setting, &self.service];
            run("sudo", &[&arguments, values].concat());
        }
    }

    impl Drop for Settings {
        fn drop(&mut self) {
            // Setting an address turns the proxy on, so off comes after it.
            // Where there was no address, the test's stays, turned off. The
            // proxy goes first, as a failure here ends the rest.
            if let Some((server, port)) = &self.web {
                self.change("-setwebproxy", &[server, port]);
            }
            self.change("-setwebproxystate", &["off"]);
            let mut bypass: Vec<&str> = self.bypass.iter().map(String::as_str).collect();
            if bypass.is_empty() {
                bypass.push(NONE);
            }
            self.change("-setproxybypassdomains", &bypass);
        }
    }

    /// The network service of the default route's interface.
    fn service() -> String {
        let route = run("route", &["-n", "get", "default"]);
        let interface = route
            .lines()
            .find_map(|line| line.trim().strip_prefix("interface: "))
            .unwrap_or_else(|| panic!("no default interface:\n{route}"));
        let services = run("networksetup", &["-listnetworkserviceorder"]);
        // Each service is a line `(1) NAME`, then one that ends in
        // `Device: INTERFACE)`.
        let device = format!("Device: {interface})");
        let mut name: Option<&str> = None;
        for line in services.lines() {
            if line.ends_with(&device)
                && let Some(name) = name
            {
                return name.to_owned();
            }
            if let Some((_, service)) = line.split_once(") ") {
                name = Some(service);
            }
        }
        panic!("no service for {interface}:\n{services}")
    }
}

/// The current user's Internet Settings, which `WinHTTP` reads.
#[cfg(target_os = "windows")]
mod system {
    use std::net::SocketAddr;

    use super::run;

    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    /// The settings as they were, put back on drop.
    pub(crate) struct Settings {
        /// The key, exported.
        file: String,
    }

    impl Settings {
        pub(crate) fn borrow() -> Self {
            let file = format!(r"{}\system-proxy.reg", env!("CARGO_TARGET_TMPDIR"));
            run("reg", &["export", KEY, &file, "/y"]);
            Self { file }
        }

        // `&self`, as the settings are to be put back after this.
        #[expect(clippy::unused_self, reason = "proves that the settings are borrowed")]
        pub(crate) fn set(&self, proxy: SocketAddr, bypass: Option<&str>) {
            set("ProxyOverride", "REG_SZ", bypass.unwrap_or_default());
            set("ProxyServer", "REG_SZ", &format!("http={proxy}"));
            set("ProxyEnable", "REG_DWORD", "1");
        }
    }

    impl Drop for Settings {
        fn drop(&mut self) {
            // An import leaves values the file does not name, so what the
            // test set is removed, or turned off, before it.
            set("ProxyEnable", "REG_DWORD", "0");
            for value in ["ProxyServer", "ProxyOverride"] {
                set(value, "REG_SZ", "");
                run("reg", &["delete", KEY, "/v", value, "/f"]);
            }
            run("reg", &["import", &self.file]);
        }
    }

    fn set(value: &str, kind: &str, data: &str) {
        run(
            "reg",
            &["add", KEY, "/v", value, "/t", kind, "/d", data, "/f"],
        );
    }
}
