fn main() {
    #[cfg(target_os = "windows")]
    {
        println!("cargo:rerun-if-changed=assets/zeronet.ico");
        let mut res = winresource::WindowsResource::new();
        res.set_icon_with_id("assets/zeronet.ico", "1");
        res.set("ProductName", "ZeroNet USB Bridge");
        res.set("FileDescription", "ZeroNet USB AOA System Tray Daemon");
        if let Err(e) = res.compile() {
            println!("cargo:warning=failed to embed Windows icon resource: {e}");
        }
    }
}
