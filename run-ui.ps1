# Windows 11: native GPUI window (M14). Uses the same vault folder as the web UI (.\pao-data).
$s = Read-Host "Vault passphrase" -AsSecureString
$env:PAO_PASSPHRASE = [System.Net.NetworkCredential]::new("", $s).Password
cargo run --release --manifest-path crates/pao-ui/Cargo.toml
