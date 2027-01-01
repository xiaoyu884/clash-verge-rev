use clash_verge_subscription::{mask_err, mask_url};

#[test]
fn discards_all_url_components() {
    for input in [
        "https://synthetic-user:synthetic-password@example.invalid/t7?flag#synthetic-fragment",
        "clash://install-config?url=https://nested.invalid/k9?token=synthetic",
        "clash-verge://install-config?url=https%3A%2F%2Fnested.invalid%2Fk9%3Ftoken%3Dsynthetic",
        "https://example.invalid:invalid/t7?token=synthetic",
        "relative/t7",
    ] {
        assert_eq!(mask_url(input), "[redacted-url]");
    }
}

#[test]
fn discards_untrusted_error_text_containing_an_embedded_url() {
    for error in [
        "request failed (HTTP://user:password@[::1]/t7?next=https://nested.invalid/k9#fragment)",
        "request failed: https%253A%252F%252Fnested.invalid%252Fk9",
    ] {
        assert_eq!(mask_err(error), "[redacted-url]");
    }
    assert_eq!(mask_err("stage=request kind=timeout"), "stage=request kind=timeout");
}
