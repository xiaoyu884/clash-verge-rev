use percent_encoding::percent_decode_str;

const REDACTED_URL: &str = "[redacted-url]";

pub fn mask_url(_url: &str) -> String {
    REDACTED_URL.to_owned()
}

pub fn mask_err(error: &str) -> String {
    let decoded = percent_decode_str(error).decode_utf8_lossy();
    let decoded = percent_decode_str(&decoded).decode_utf8_lossy();
    let lower = decoded.to_ascii_lowercase();
    if lower.contains("//")
        || ["http:", "https:", "clash:", "clash-verge:"]
            .iter()
            .any(|scheme| lower.contains(scheme))
    {
        REDACTED_URL.to_owned()
    } else {
        error.to_owned()
    }
}
