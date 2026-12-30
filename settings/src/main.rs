//! The program of the Wi-Fi page of Settings (docs/settings.md).

mod page;
mod service;
#[cfg(test)]
mod tests;

fn main() -> std::io::Result<()> {
    stormsettings_api::serve(page::Wifi::new(stormwifi::api::SOCKET.into()))
}
