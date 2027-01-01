use reqwest::{Error, StatusCode, header::InvalidHeaderValue};
use std::{
    fmt,
    io::{self, ErrorKind},
};

#[derive(Debug)]
pub(super) struct LegacyTls;

impl LegacyTls {
    pub(super) const MESSAGE: &str =
        "Remote server uses legacy TLS; only TLS 1.2/1.3 is supported. TLS 1.0/1.1 is insecure";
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

#[derive(Debug)]
pub(super) struct FallbackError {
    pub(super) platform: anyhow::Error,
    pub(super) fallback: anyhow::Error,
}

impl fmt::Display for FallbackError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "static webpki roots fallback failed after platform TLS verifier failed: {:#}",
            self.fallback
        )
    }
}

impl std::error::Error for FallbackError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.platform.as_ref())
    }
}

pub struct RequestDiagnostic {
    pub stage: &'static str,
    pub kind: &'static str,
    pub status: Option<u16>,
    pub legacy_tls_notice: Option<&'static str>,
}

impl RequestDiagnostic {
    pub fn from_error(error: &anyhow::Error) -> Self {
        let error = error
            .downcast_ref::<FallbackError>()
            .map_or(error, |error| &error.fallback);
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
        } else if let Some(kind) = error
            .chain()
            .find_map(|source| match source.downcast_ref::<io::Error>()?.kind() {
                ErrorKind::ConnectionRefused => Some("connection_refused"),
                ErrorKind::ConnectionReset => Some("connection_reset"),
                ErrorKind::TimedOut => Some("timeout"),
                ErrorKind::UnexpectedEof => Some("unexpected_eof"),
                ErrorKind::NetworkUnreachable => Some("network_unreachable"),
                ErrorKind::HostUnreachable => Some("host_unreachable"),
                _ => None,
            })
        {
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
