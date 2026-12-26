//! What the suite can tell of the device it runs on, without the app's help.
//! iOS tells a process nothing without Objective-C, so its app does
//! (`Settings::os_version`, `Settings::device`).

use std::process::Command;

/// The operating system's version.
pub(crate) fn os_version() -> Option<String> {
    match std::env::consts::OS {
        "linux" => {
            let release = std::fs::read_to_string("/etc/os-release").ok()?;
            let name = release
                .lines()
                .find_map(|line| line.strip_prefix("PRETTY_NAME="))?
                .trim_matches('"');
            let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
            Some(format!("{name}, kernel {}", kernel.trim()))
        }
        "android" => output("getprop", &["ro.build.version.release"]),
        "macos" => output("sw_vers", &["-productVersion"]),
        "windows" => output("cmd", &["/c", "ver"]),
        _ => None,
    }
}

/// The device's model.
pub(crate) fn model() -> Option<String> {
    match std::env::consts::OS {
        "linux" => [
            "/sys/devices/virtual/dmi/id/product_name",
            "/proc/device-tree/model",
        ]
        .iter()
        .find_map(|path| text(&std::fs::read(path).ok()?)),
        "android" => output("getprop", &["ro.product.model"]),
        "macos" => output("sysctl", &["-n", "hw.model"]),
        "windows" => {
            let key = r"HKLM\HARDWARE\DESCRIPTION\System\BIOS";
            let value = output("reg", &["query", key, "/v", "SystemProductName"])?;
            // `    SystemProductName    REG_SZ    MODEL`
            text(value.split_once("REG_SZ")?.1.as_bytes())
        }
        _ => None,
    }
}

/// What `program` prints, when it succeeds and prints something.
fn output(program: &str, arguments: &[&str]) -> Option<String> {
    let output = Command::new(program).args(arguments).output().ok()?;
    output.status.success().then(|| text(&output.stdout))?
}

fn text(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let text = text.trim_matches(|c: char| c.is_whitespace() || c == '\0');
    (!text.is_empty()).then(|| text.to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_host_is_described() {
        // Not every host has both files, or a model; what is read is clean.
        for value in [super::os_version(), super::model()].into_iter().flatten() {
            assert_eq!(value.trim(), value);
        }
        #[cfg(any(target_os = "macos", target_os = "windows", target_os = "android"))]
        assert!(super::os_version().is_some());
    }

    #[test]
    fn a_device_tree_string_loses_its_terminator() {
        assert_eq!(super::text(b"Board 1\0").as_deref(), Some("Board 1"));
        assert_eq!(super::text(b" \n"), None);
    }
}
