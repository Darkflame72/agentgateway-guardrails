fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")?;
    let proto_path = format!("{manifest_dir}/proto/ext_mcp.proto");
    let proto_dir = format!("{manifest_dir}/proto");
    let descriptors = protox::compile([proto_path], [proto_dir])?;
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(false)
        .compile_fds(descriptors)?;
    println!("cargo:rerun-if-changed={manifest_dir}/proto/ext_mcp.proto");
    Ok(())
}
