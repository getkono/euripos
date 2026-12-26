//! The clients under test, each with the settings its own documentation gives
//! a new user.

use std::error::Error;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

use crate::workload::{Exchange, Reference};

/// hyper-util's `client::legacy::Client` as its builder makes it, over
/// hyper-rustls with the platform's certificate verifier and ring.
#[derive(Clone)]
pub struct HyperUtil(Client<HttpsConnector<HttpConnector>, Full<Bytes>>);

impl HyperUtil {
    /// A client with every default.
    ///
    /// # Errors
    ///
    /// Fails when the platform verifier cannot be set up.
    pub fn new() -> Result<Self, Box<dyn Error>> {
        let connector = HttpsConnectorBuilder::new()
            .with_provider_and_platform_verifier(rustls::crypto::ring::default_provider())?
            .https_or_http()
            .enable_all_versions()
            .build();
        Ok(Self(Client::builder(TokioExecutor::new()).build(connector)))
    }
}

impl Reference for HyperUtil {
    const PACKAGE: &'static str = "hyper-util";
    type Request = http::Request<Full<Bytes>>;

    fn request(request: http::Request<Bytes>) -> Self::Request {
        request.map(Full::new)
    }

    async fn exchange(
        &self,
        request: Self::Request,
        exchange: &mut Exchange,
    ) -> Result<(), &'static str> {
        let response = self.0.request(request).await.map_err(|error| {
            if error.is_connect() {
                "Connect"
            } else {
                "Request"
            }
        })?;
        exchange.head(response.status());
        let mut body = response.into_body();
        while let Some(frame) = body.frame().await {
            if let Some(data) = frame.map_err(|_| "Body")?.data_ref() {
                exchange.data(data);
            }
        }
        Ok(())
    }
}

/// reqwest's `Client` as its builder makes it, on ring.
#[derive(Clone)]
pub struct Reqwest(reqwest::Client);

impl Reqwest {
    /// A client with every default.
    ///
    /// # Errors
    ///
    /// Fails when reqwest cannot set up TLS.
    pub fn new() -> Result<Self, Box<dyn Error>> {
        Self::from_builder(reqwest::Client::builder())
    }

    /// The client `builder` makes. Ring becomes the process's crypto provider
    /// unless there is one, since reqwest without aws-lc-rs takes the
    /// process's.
    ///
    /// # Errors
    ///
    /// Fails when reqwest cannot set up TLS.
    pub fn from_builder(builder: reqwest::ClientBuilder) -> Result<Self, Box<dyn Error>> {
        // An error means a provider is installed already.
        let _ = rustls::crypto::ring::default_provider().install_default();
        Ok(Self(builder.build()?))
    }
}

impl Reference for Reqwest {
    const PACKAGE: &'static str = "reqwest";
    type Request = reqwest::Request;

    fn request(request: http::Request<Bytes>) -> Self::Request {
        // `Args` holds only absolute http and https URLs.
        request
            .try_into()
            .expect("an absolute http or https URI is a URL")
    }

    async fn exchange(
        &self,
        request: Self::Request,
        exchange: &mut Exchange,
    ) -> Result<(), &'static str> {
        let mut response = self.0.execute(request).await.map_err(|error| {
            if error.is_connect() {
                "Connect"
            } else {
                "Request"
            }
        })?;
        exchange.head(response.status());
        while let Some(data) = response.chunk().await.map_err(|_| "Body")? {
            exchange.data(&data);
        }
        Ok(())
    }
}
