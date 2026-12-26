//! The arguments of `examples/baseline.rs`, with its defaults.

use http::Uri;

pub(crate) const USAGE: &str =
    "<download|small|upload> <url> [--requests N] [--concurrency C] [--upload-bytes B]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Workload {
    Download,
    Small,
    Upload,
}

impl Workload {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::Small => "small",
            Self::Upload => "upload",
        }
    }
}

/// One workload against one URL.
#[derive(Debug)]
pub struct Args {
    pub(crate) workload: Workload,
    pub(crate) url: Uri,
    pub(crate) requests: usize,
    pub(crate) concurrency: usize,
    pub(crate) upload_bytes: usize,
}

impl Args {
    /// Parses a command line, without the program's name.
    ///
    /// # Errors
    ///
    /// Says what is wrong with the command line.
    pub fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let workload = match args.next().as_deref() {
            Some("download") => Workload::Download,
            Some("small") => Workload::Small,
            Some("upload") => Workload::Upload,
            Some(other) => return Err(format!("unknown workload `{other}`")),
            None => return Err("missing workload".into()),
        };
        let url = args.next().ok_or("missing url")?;
        let url: Uri = url.parse().map_err(|error| format!("bad url: {error}"))?;
        // The clients reject other URLs in different ways, one of them before
        // there is a request to measure.
        if url.host().is_none() || !matches!(url.scheme_str(), Some("http" | "https")) {
            return Err("bad url: not an absolute http or https url".into());
        }
        // reqwest takes the `url` crate's URLs, which are fewer than `Uri`
        // holds: no port above 65535, for one.
        reqwest::Url::parse(&url.to_string()).map_err(|error| format!("bad url: {error}"))?;
        let mut requests = if workload == Workload::Small { 100 } else { 1 };
        let mut concurrency = 1;
        let mut upload_bytes = 1 << 20;
        while let Some(flag) = args.next() {
            let value = args.next().ok_or(format!("{flag} needs a value"))?;
            let value: usize = value
                .parse()
                .map_err(|error| format!("{flag} {value}: {error}"))?;
            match flag.as_str() {
                "--requests" => requests = value,
                "--concurrency" => concurrency = value,
                "--upload-bytes" => upload_bytes = value,
                other => return Err(format!("unknown option `{other}`")),
            }
        }
        if requests == 0 || concurrency == 0 {
            return Err("--requests and --concurrency must be at least 1".into());
        }
        if workload != Workload::Small {
            // Only `small` runs requests concurrently.
            concurrency = 1;
        }
        Ok(Self {
            workload,
            url,
            requests,
            concurrency,
            upload_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Args, Workload};

    fn args(line: &str) -> Result<Args, String> {
        Args::parse(line.split_whitespace().map(str::to_owned))
    }

    #[test]
    fn parses_each_workload_with_its_defaults() {
        let small = args("small http://127.0.0.1/").expect("small");
        assert_eq!(
            (small.workload, small.requests, small.concurrency),
            (Workload::Small, 100, 1)
        );
        let upload = args("upload https://example.com/").expect("upload");
        assert_eq!(
            (upload.workload, upload.requests, upload.upload_bytes),
            (Workload::Upload, 1, 1 << 20)
        );
        let download = args("download http://x/").expect("download");
        assert_eq!(
            (download.workload, download.requests),
            (Workload::Download, 1)
        );
    }

    #[test]
    fn options_override_the_defaults() {
        let small = args("small http://x/ --requests 7 --concurrency 3").expect("small");
        assert_eq!((small.requests, small.concurrency), (7, 3));
        let upload = args("upload http://x/ --upload-bytes 10 --requests 3").expect("upload");
        assert_eq!((upload.requests, upload.upload_bytes), (3, 10));
        let download = args("download http://x/ --concurrency 8").expect("download");
        assert_eq!(download.concurrency, 1, "download runs one at a time");
    }

    #[test]
    fn rejects_what_it_cannot_run() {
        for line in [
            "",
            "stream http://x/",
            "small",
            "small /relative",
            "small ftp://x/",
            "small http://127.0.0.1:99999/",
            "small http://999.999.999.999/",
            "small http://x/ --requests",
            "small http://x/ --requests many",
            "small http://x/ --requests 0",
            "small http://x/ --concurrency 0",
            "small http://x/ --retries 1",
        ] {
            assert!(args(line).is_err(), "`{line}` was accepted");
        }
    }
}
