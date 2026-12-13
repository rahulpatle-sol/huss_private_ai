fn main() {
    println!("cargo:rerun-if-changed=assets/icon.png");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let ico = std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("icon.ico");
    image::open("assets/icon.png")
        .expect("assets/icon.png not found or not a PNG")
        .resize_exact(256, 256, image::imageops::FilterType::Lanczos3)
        .into_rgba8()
        .save(&ico)
        .expect("could not write icon.ico");
    winresource::WindowsResource::new()
        .set_icon(ico.to_str().unwrap())
        .compile()
        .expect("could not embed the icon");
}