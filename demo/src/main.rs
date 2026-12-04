#[cfg(feature = "ssr")]
#[tokio::main]
async fn main() -> Result<(), String> {
    aeacus_demo::server::run().await
}

// The wasm build has the library alone; this binary is the server's.
#[cfg(not(feature = "ssr"))]
fn main() {}
