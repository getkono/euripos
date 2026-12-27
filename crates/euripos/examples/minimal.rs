//! The smallest program that uses euripos as an application does: one `https`
//! request, its body read to the end, and the network facts. `mise run size`
//! builds it per target and reports its stripped size, so what these calls
//! reach (the pool, TLS and its crypto provider, the platform module) is what
//! the size budget holds (docs/adr/0001-crypto-provider.md).

use euripos::Client;
use euripos::http::Request;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::new();
    let request = Request::get("https://example.com/").body(())?;
    let mut response = client.send(request).await?;
    let mut bytes = 0;
    while let Some(chunk) = response.body_mut().chunk().await? {
        bytes += chunk.len();
    }
    println!("{}: {bytes} bytes", response.status());
    println!("{:?}", client.network_facts());
    Ok(())
}
