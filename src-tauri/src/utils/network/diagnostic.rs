use reqwest::{Error, StatusCode, header::InvalidHeaderValue};
use std::{
    fmt,
    io::{self, ErrorKind},
};

#[derive(Debug)]
pub(super) struct LegacyTls;

impl LegacyTls {
    const MESSAGE: &str = "Subscription server uses legacy TLS; only TLS 1.2/1.3 is supported. TLS 1.0/1.1 is insecure";
}

impl fmt::Display for LegacyTls {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(Self::MESSAGE)
    }
}

#[derive(Debug)]
pub(super) struct ResponseBody(pub(super) StatusCode);

impl fmt::Display for ResponseBody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Failed to read response body")
    }
}

pub(crate) struct RequestDiagnostic {
    pub(crate) stage: &'static str,
    pub(crate) kind: &'static str,
    pub(crate) status: Option<u16>,
    pub(crate) legacy_tls_notice: Option<&'static str>,
}

impl RequestDiagnostic {
    pub(crate) fn from_error(error: &anyhow::Error) -> Self {
        let request = error.chain().find_map(|source| source.downcast_ref::<Error>());
        let body = error.downcast_ref::<ResponseBody>();
        let legacy_tls = error.downcast_ref::<LegacyTls>().is_some();
        let stage = match request {
            _ if body.is_some() => "body",
            Some(request) if !request.is_builder() => "request",
            _ => "build",
        };
        let kind = if legacy_tls {
            "legacy_tls"
        } else if error
            .chain()
            .any(|source| source.is::<http_body_util::LengthLimitError>())
        {
            "body_too_large"
        } else if request.is_some_and(Error::is_timeout) {
            "timeout"
        } else if request.is_some_and(Error::is_redirect) {
            "redirect"
        } else if error.chain().any(|source| {
            source.is::<rustls::Error>()
                || source
                    .downcast_ref::<io::Error>()
                    .and_then(io::Error::get_ref)
                    .is_some_and(|inner| inner.is::<rustls::Error>())
        }) {
            "tls"
        } else if let Some(kind) = error.chain().find_map(io_kind) {
            kind
        } else if body.is_some() {
            "body_read"
        } else if request.is_some_and(Error::is_connect) {
            "connect"
        } else if error.is::<InvalidHeaderValue>() {
            "invalid_header"
        } else if stage == "build" {
            "request_build"
        } else {
            "transport"
        };

        Self {
            stage,
            kind,
            status: body
                .map(|body| body.0)
                .or_else(|| request.and_then(Error::status))
                .map(|status| status.as_u16()),
            legacy_tls_notice: legacy_tls.then_some(LegacyTls::MESSAGE),
        }
    }
}

fn io_kind(source: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    match source.downcast_ref::<io::Error>()?.kind() {
        ErrorKind::ConnectionRefused => Some("connection_refused"),
        ErrorKind::ConnectionReset => Some("connection_reset"),
        ErrorKind::TimedOut => Some("timeout"),
        ErrorKind::UnexpectedEof => Some("unexpected_eof"),
        ErrorKind::NetworkUnreachable => Some("network_unreachable"),
        ErrorKind::HostUnreachable => Some("host_unreachable"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{LegacyTls, RequestDiagnostic};

    #[test]
    fn legacy_tls_notice_survives_network_context() {
        let error = anyhow::anyhow!("synthetic-transport")
            .context(LegacyTls)
            .context("static webpki roots fallback failed after platform TLS verifier failed");
        let report = RequestDiagnostic::from_error(&error);
        assert_eq!(report.kind, "legacy_tls");
        assert_eq!(report.legacy_tls_notice, Some(LegacyTls::MESSAGE));
    }
}
