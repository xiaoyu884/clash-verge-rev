use super::{PrfExtra, PrfItem, PrfOption};

use crate::{
    config::profiles,
    utils::{
        dirs, help,
        network::{NetworkManager, ProxyType},
        tmpl,
    },
};
use anyhow::{Context as _, Result, bail};
use clash_verge_network::RequestDiagnostic;
use clash_verge_profile::{CompanionKind, RemoteProfileRefresh};
use clash_verge_subscription::{SubscriptionError, decode_subscription, parse_subscription_url};
use std::time::{Duration, Instant};
use tauri::Url;
use tokio::fs;
use tracing::instrument::WithSubscriber as _;
use tristr::alias::String;

/// Builds an item from a partial value that must include `itype`.
pub(super) async fn build_profile(item: &PrfItem, file_data: Option<String>) -> Result<PrfItem> {
    let itype = item
        .itype
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("type should not be null"))?;
    match itype.as_str() {
        "remote" => {
            let url = item
                .url
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("url should not be null"))?;
            let name = item.name.as_ref();
            let desc = item.desc.as_ref();
            let option = item.option.as_ref();
            build_remote_profile(url, name, desc, option).await
        }
        "local" => from_local(item, file_data).await,
        typ => bail!("invalid profile item type \"{typ}\""),
    }
}

async fn append_companion_item(item: &mut PrfItem) -> Result<String> {
    profiles::append_profile(item).await?;
    item.uid
        .clone()
        .ok_or_else(|| anyhow::anyhow!("appended companion item has no uid"))
}

async fn append_missing_companions(mut options: PrfOption) -> Result<PrfOption> {
    if options.merge.is_none() {
        options.merge = Some(append_companion_item(&mut build_merge_profile(None)).await?);
    }
    if options.script.is_none() {
        options.script = Some(append_companion_item(&mut build_script_profile(None)).await?);
    }
    if options.rules.is_none() {
        options.rules = Some(append_companion_item(&mut from_rules()).await?);
    }
    if options.proxies.is_none() {
        options.proxies = Some(append_companion_item(&mut from_proxies()).await?);
    }
    if options.groups.is_none() {
        options.groups = Some(append_companion_item(&mut from_groups()).await?);
    }
    Ok(options)
}

async fn from_local(item: &PrfItem, file_data: Option<String>) -> Result<PrfItem> {
    let uid = help::get_uid("L").into();
    let options = append_missing_companions(PrfOption::for_local(item.option.as_ref())).await?;
    Ok(PrfItem::local(
        uid,
        item,
        options,
        chrono::Local::now().timestamp() as usize,
        file_data.unwrap_or_else(|| tmpl::ITEM_LOCAL.into()),
    ))
}

pub(crate) struct DownloadedSubscription {
    url: Url,
    suggested_name: Option<std::string::String>,
    extra: Option<PrfExtra>,
    update_interval_minutes: Option<u64>,
    home: Option<String>,
    body: String,
}

pub(crate) async fn build_remote_profile(
    url: &str,
    name: Option<&String>,
    desc: Option<&String>,
    option: Option<&PrfOption>,
) -> Result<PrfItem> {
    let mut downloaded = download_subscription(url, option, subscription_proxy(option)).await?;
    let uid = help::get_uid("R").into();
    let suggested_name = downloaded.suggested_name.take();
    let url = downloaded.url.as_str().into();
    let refresh = prepare_remote_refresh(downloaded, option).await?;
    Ok(PrfItem::remote(uid, url, name, suggested_name, desc, refresh))
}

pub(crate) fn subscription_proxy(options: Option<&PrfOption>) -> ProxyType {
    if options.and_then(|options| options.self_proxy) == Some(true) {
        ProxyType::Localhost
    } else if options.and_then(|options| options.with_proxy) == Some(true) {
        ProxyType::System
    } else {
        ProxyType::None
    }
}

pub(crate) async fn download_subscription(
    url: &str,
    option: Option<&PrfOption>,
    proxy: ProxyType,
) -> Result<DownloadedSubscription> {
    let started = Instant::now();
    let route = match proxy {
        ProxyType::None => "direct",
        ProxyType::Localhost => "clash_proxy",
        ProxyType::System => "system_proxy",
    };
    let failure = |stage: &str, kind: &str, status: Option<u16>| {
        let status = status.map_or_else(|| "-".to_owned(), |code| code.to_string());
        anyhow::anyhow!(
            "subscription failed: stage={stage} kind={kind} requested_route={route} status={status} elapsed_ms={}",
            started.elapsed().as_millis()
        )
    };
    let accept_invalid_certs = option.is_some_and(|o| o.danger_accept_invalid_certs.unwrap_or(false));
    let user_agent = option.and_then(|o| o.user_agent.clone());
    let timeout = option.and_then(|o| o.timeout_seconds).unwrap_or(20);
    let url = parse_subscription_url(url).map_err(|_| failure("parse", "invalid_url", None))?;

    // reqwest logs hosts before returning an error. https://docs.rs/reqwest/0.13.6/src/reqwest/connect.rs.html#933
    let resp = match NetworkManager::new()
        .get(
            url.as_str(),
            proxy,
            Some(timeout),
            user_agent.map(std::string::String::from),
            accept_invalid_certs,
        )
        .with_subscriber(tracing::Dispatch::none())
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let diagnostic = RequestDiagnostic::from_error(&e);
            let error = failure(diagnostic.stage, diagnostic.kind, diagnostic.status);
            let error = match diagnostic.legacy_tls_notice {
                Some(notice) => error.context(notice),
                None => error,
            };
            tokio::time::sleep(Duration::from_millis(100)).await;
            return Err(error);
        }
    };

    let status_code = resp.status();
    if !status_code.is_success() {
        return Err(failure("response", "http_status", Some(status_code.as_u16())));
    }

    let document = decode_subscription(&url, resp.headers(), resp.text()).map_err(|error| {
        let kind = match error {
            SubscriptionError::InvalidYaml(_) => "invalid_yaml",
            SubscriptionError::MissingProviders => "missing_providers",
        };
        failure("decode", kind, Some(status_code.as_u16()))
    })?;
    let extra = document.usage.map(|usage| PrfExtra {
        upload: usage.upload,
        download: usage.download,
        total: usage.total,
        expire: usage.expire,
    });
    Ok(DownloadedSubscription {
        suggested_name: document.filename,
        update_interval_minutes: document.update_interval_minutes,
        home: document.home.map(Into::into),
        body: document.body.into(),
        url,
        extra,
    })
}

pub(crate) async fn prepare_remote_refresh(
    downloaded: DownloadedSubscription,
    option: Option<&PrfOption>,
) -> Result<RemoteProfileRefresh> {
    let options = append_missing_companions(PrfOption::for_remote(option, downloaded.update_interval_minutes)).await?;
    Ok(RemoteProfileRefresh {
        extra: downloaded.extra,
        home: downloaded.home,
        updated: chrono::Local::now().timestamp() as usize,
        option: options,
        body: downloaded.body,
    })
}

pub(super) fn build_merge_profile(uid: Option<String>) -> PrfItem {
    let (id, template) = if let Some(uid) = uid {
        (uid, tmpl::ITEM_MERGE.into())
    } else {
        (help::get_uid("m").into(), tmpl::ITEM_MERGE_EMPTY.into())
    };
    PrfItem::companion(
        CompanionKind::Merge,
        id,
        chrono::Local::now().timestamp() as usize,
        template,
    )
}

pub(super) fn build_script_profile(uid: Option<String>) -> PrfItem {
    let id = uid.unwrap_or_else(|| help::get_uid("s").into());
    PrfItem::companion(
        CompanionKind::Script,
        id,
        chrono::Local::now().timestamp() as usize,
        tmpl::ITEM_SCRIPT.into(),
    )
}

fn new_seq_item(prefix: &str, kind: CompanionKind, template: &str) -> PrfItem {
    PrfItem::companion(
        kind,
        help::get_uid(prefix).into(),
        chrono::Local::now().timestamp() as usize,
        template.into(),
    )
}

fn from_rules() -> PrfItem {
    new_seq_item("r", CompanionKind::Rules, tmpl::ITEM_RULES)
}

fn from_proxies() -> PrfItem {
    new_seq_item("p", CompanionKind::Proxies, tmpl::ITEM_PROXIES)
}

fn from_groups() -> PrfItem {
    new_seq_item("g", CompanionKind::Groups, tmpl::ITEM_GROUPS)
}

pub(crate) async fn read_profile_item_file(file: Option<&str>) -> Result<String> {
    let file = file.ok_or_else(|| anyhow::anyhow!("could not find the file"))?;
    let path = dirs::app_profiles_dir()?.join(file);
    let content = fs::read_to_string(&path)
        .await
        .with_context(|| format!("failed to read the file \"{}\"", path.display()))?;
    Ok(content.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
        net::{TcpListener, TcpStream},
    };

    async fn read_request(socket: &mut BufReader<TcpStream>) -> std::io::Result<std::string::String> {
        let mut request = std::string::String::new();
        socket.read_line(&mut request).await?;
        let mut line = std::string::String::new();
        loop {
            line.clear();
            if socket.read_line(&mut line).await? == 0 || line == "\r\n" {
                return Ok(request);
            }
        }
    }

    #[tokio::test]
    async fn invalid_subscription_url_omits_input() -> Result<()> {
        let input = "https://synthetic-user:synthetic-password@example.invalid:bad/t7?token=synthetic";
        let error = download_subscription(input, None, ProxyType::None)
            .await
            .err()
            .context("expected an invalid port")?;
        assert!(
            format!("{error:?}")
                .starts_with("subscription failed: stage=parse kind=invalid_url requested_route=direct status=-")
        );
        Ok(())
    }

    #[tokio::test]
    async fn subscription_transport_error_omits_request_secrets() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let url =
            format!("http://synthetic-user:synthetic-password@{address}/t7?token=synthetic-query#synthetic-fragment");
        let server = async move {
            let (socket, _) = listener.accept().await?;
            let mut socket = BufReader::new(socket);
            assert!(read_request(&mut socket).await?.contains("/t7?token=synthetic-query"));
            Ok::<_, std::io::Error>(())
        };
        let option = PrfOption {
            timeout_seconds: Some(3),
            ..Default::default()
        };
        let (received, result) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, download_subscription(&url, Some(&option), ProxyType::None))
        })
        .await?;
        received?;
        let error = result.err().context("expected a transport failure")?;
        for report in [
            format!("{error}"),
            format!("{error:#}"),
            format!("{error:?}"),
            format!("{error:#?}"),
        ] {
            for secret in ["127.0.0.1", "/t7", "token=", "synthetic-"] {
                assert!(!report.contains(secret), "unexpected request data");
            }
        }
        assert_eq!(error.chain().count(), 1);
        let message = error.to_string();
        assert!(message.contains("stage=request"));
        assert!(
            ["kind=transport", "kind=unexpected_eof", "kind=connection_reset"]
                .iter()
                .any(|kind| message.contains(kind))
        );
        assert!(message.contains("requested_route=direct status=- elapsed_ms="));
        Ok(())
    }

    #[tokio::test]
    async fn subscription_http_error_preserves_status_without_redirect_secrets() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/t7?token=synthetic-query", listener.local_addr()?);
        let server = async move {
            for (request_target, response) in [
                (
                    "/t7?token=synthetic-query",
                    "HTTP/1.1 302 Found\r\nLocation: /k8?follow=synthetic-redirect\r\n\
                     Content-Length: 0\r\nConnection: close\r\n\r\n",
                ),
                (
                    "/k8?follow=synthetic-redirect",
                    "HTTP/1.1 403 synthetic-status\r\nContent-Length: 14\r\nConnection: close\r\n\r\nsynthetic-body",
                ),
            ] {
                let (socket, _) = listener.accept().await?;
                let mut socket = BufReader::new(socket);
                assert!(read_request(&mut socket).await?.contains(request_target));
                socket.get_mut().write_all(response.as_bytes()).await?;
            }
            Ok::<_, std::io::Error>(())
        };
        let (received, result) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, download_subscription(&url, None, ProxyType::None))
        })
        .await?;
        received?;
        let error = result.err().context("expected an HTTP failure")?;
        for report in [format!("{error:#}"), format!("{error:?}")] {
            assert!(report.contains("stage=response kind=http_status requested_route=direct status=403"));
            assert!(!report.contains("synthetic-"));
            assert!(!report.contains("/k8"));
        }
        Ok(())
    }

    #[tokio::test]
    async fn import_and_refresh_share_subscription_decoding() -> Result<()> {
        const BODY: &str = "# keep this comment\nproxies: []\n";
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/subscription", listener.local_addr()?);
        let server = tokio::spawn(async move {
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\
                Content-Disposition: attachment; filename=remote.yaml\r\n\
                Profile-Update-Interval: 2\r\n\
                Profile-Web-Page-Url: https://example.invalid/\r\n\
                Subscription-Userinfo: upload=1; download=2; total=3; expire=4\r\n\r\n{BODY}",
                BODY.len()
            );
            for _ in 0..2 {
                let (socket, _) = listener.accept().await?;
                let mut socket = BufReader::new(socket);
                let mut line = std::string::String::new();
                loop {
                    line.clear();
                    if socket.read_line(&mut line).await? == 0 || line == "\r\n" {
                        break;
                    }
                }
                socket.get_mut().write_all(response.as_bytes()).await?;
            }
            Ok::<_, std::io::Error>(())
        });
        let option = PrfOption {
            update_interval: Some(0),
            allow_auto_update: Some(false),
            timeout_seconds: Some(5),
            merge: Some("test-merge".into()),
            script: Some("test-script".into()),
            rules: Some("test-rules".into()),
            proxies: Some("test-proxies".into()),
            groups: Some("test-groups".into()),
            ..Default::default()
        };
        let item: clash_verge_profile::PrfItem = build_remote_profile(&url, None, None, Some(&option)).await?;
        let refresh_option = PrfOption {
            update_interval: None,
            ..option
        };
        let downloaded = download_subscription(&url, Some(&refresh_option), ProxyType::None).await?;
        let refresh = prepare_remote_refresh(downloaded, Some(&refresh_option)).await?;
        server.await??;
        assert_eq!(item.itype.as_deref(), Some("remote"));
        assert_eq!(item.name.as_deref(), Some("remote.yaml"));
        assert_eq!(item.home.as_deref(), Some("https://example.invalid/"));
        assert_eq!(item.file_data.as_deref(), Some(BODY));
        assert_eq!(item.current_merge().map(String::as_str), Some("test-merge"));
        let usage = item.extra.context("expected decoded usage")?;
        assert_eq!((usage.upload, usage.download, usage.total, usage.expire), (1, 2, 3, 4));
        let fetched_option = item.option.context("expected profile options")?;
        assert_eq!(fetched_option.update_interval, Some(0));
        assert_eq!(fetched_option.allow_auto_update, Some(false));

        assert_eq!(refresh.body.as_str(), BODY);
        assert_eq!(refresh.home, item.home);
        let usage = refresh.extra.context("expected refresh usage")?;
        assert_eq!((usage.upload, usage.download, usage.total, usage.expire), (1, 2, 3, 4));
        assert_eq!(
            refresh.option,
            PrfOption {
                update_interval: Some(120),
                ..fetched_option
            }
        );
        Ok(())
    }
}
