use url::{Host, Url};

/// Well-known cloud-provider metadata service IPv4 addresses.
/// These must never be reachable through user-supplied URLs.
const CLOUD_METADATA_IPV4: &[std::net::Ipv4Addr] = &[
    // AWS / GCP / Azure / DigitalOcean / OpenStack / HP Helion
    std::net::Ipv4Addr::new(169, 254, 169, 254),
    // AWS ECS task metadata
    std::net::Ipv4Addr::new(169, 254, 170, 2),
    // Oracle Cloud
    std::net::Ipv4Addr::new(192, 0, 0, 192),
    // Alibaba Cloud
    std::net::Ipv4Addr::new(100, 100, 100, 200),
];

/// Well-known cloud-provider metadata service IPv6 addresses.
const CLOUD_METADATA_IPV6: &[std::net::Ipv6Addr] = &[
    // AWS EC2 IPv6 metadata endpoint
    std::net::Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254),
];

/// Hostnames used by cloud providers for metadata services.
const CLOUD_METADATA_HOSTNAMES: &[&str] = &["metadata.google.internal", "metadata"];

/// Returns `true` if `ip` is a loopback or unspecified address.
fn is_loopback_or_unspecified_v4(ip: std::net::Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}

/// Returns `true` if `ip` is a loopback or unspecified IPv6 address, or carries
/// a loopback or unspecified IPv4 address in a form [`embedded_ipv4`] decodes.
fn is_loopback_or_unspecified_v6(ip: std::net::Ipv6Addr) -> bool {
    ip.is_loopback() || ip.is_unspecified() || embedded_ipv4(ip).is_some_and(is_loopback_or_unspecified_v4)
}

/// Returns `true` if the given IPv4 address is a cloud metadata endpoint.
fn is_cloud_metadata_v4(ip: std::net::Ipv4Addr) -> bool {
    CLOUD_METADATA_IPV4.contains(&ip)
}

/// The IPv4 address an IPv6 address carries in its IPv4-mapped (`::ffff:0:0/96`),
/// 6to4 (`2002::/16`) or NAT64 form: the well-known prefix (`64:ff9b::/96`), or
/// a `/96` of the local-use prefix (`64:ff9b:1::/96`). The classifiers below treat
/// such an address like the IPv4 address it carries.
fn embedded_ipv4(ip: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let [_, _, a, b, c, d, .., w, x, y, z] = ip.octets();
    match ip.segments() {
        [0, 0, 0, 0, 0, 0xffff, ..] | [0x64, 0xff9b, 0 | 1, 0, 0, 0, ..] => Some(std::net::Ipv4Addr::new(w, x, y, z)),
        [0x2002, ..] => Some(std::net::Ipv4Addr::new(a, b, c, d)),
        _ => None,
    }
}

/// Returns `true` if the given IPv6 address is a cloud metadata endpoint,
/// including the forms [`embedded_ipv4`] decodes (e.g. `::ffff:169.254.169.254`).
fn is_cloud_metadata_v6(ip: std::net::Ipv6Addr) -> bool {
    CLOUD_METADATA_IPV6.contains(&ip) || embedded_ipv4(ip).is_some_and(is_cloud_metadata_v4)
}

/// Returns `true` if the hostname matches a cloud metadata hostname.
fn is_cloud_metadata_hostname(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    let h = h
        .strip_suffix('.')
        .unwrap_or(&h);
    CLOUD_METADATA_HOSTNAMES
        .iter()
        .any(|blocked| *h == **blocked)
}

/// Returns `true` if the parsed URL host is a cloud metadata endpoint.
/// Does NOT block loopback — suitable for the forwarding layer where
/// localhost targets are legitimate in dev/test.
fn is_cloud_metadata_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(ip) => is_cloud_metadata_v4(*ip),
        Host::Ipv6(ip) => is_cloud_metadata_v6(*ip),
        Host::Domain(domain) => is_cloud_metadata_hostname(domain),
    }
}

/// Returns `true` if the parsed URL host is a cloud metadata endpoint
/// OR a loopback/unspecified address. Used at ingestion time (API handlers).
fn is_blocked_host(host: &Host<&str>) -> bool {
    if is_cloud_metadata_host(host) {
        return true;
    }
    match host {
        Host::Ipv4(ip) => is_loopback_or_unspecified_v4(*ip),
        Host::Ipv6(ip) => is_loopback_or_unspecified_v6(*ip),
        Host::Domain(domain) => {
            let h = domain.to_ascii_lowercase();
            let h = h
                .strip_suffix('.')
                .unwrap_or(&h);
            h == "localhost" || h.ends_with(".localhost")
        }
    }
}

/// `raw` parsed as an `http` or `https` URL. The `url` crate's parse errors do not repeat
/// the input.
fn parse_http_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw).map_err(|e| format!("Invalid URL: {}", e))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("URL scheme must be http or https".into());
    }
    Ok(parsed)
}

/// Validate that a URL does not point to a cloud-provider metadata service or
/// loopback address.
///
/// Accepts `http://` and `https://` URLs to private RFC 1918 ranges (same-VPC
/// agent traffic is legitimate). Only blocks:
///   - Cloud metadata IPs (AWS, GCP, Azure, Oracle, Alibaba, DigitalOcean, …)
///   - Cloud metadata hostnames (`metadata.google.internal`, `metadata`)
///   - Loopback / unspecified addresses (`127.x`, `localhost`, `::1`, `0.0.0.0`)
///   - Embedded credentials (`user:pass@host`)
///
/// Returns the parsed [`Url`] on success, or a human-readable error string. The URL can be a
/// credential, such as a Slack webhook URL, so no error repeats it; a blocked host is named.
pub fn validate_url_not_cloud_metadata(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL must not be empty".into());
    }

    let parsed = parse_http_url(trimmed)?;

    if parsed.host().is_none() {
        return Err("URL must include a host".into());
    }

    if parsed
        .host_str()
        .is_some_and(|h| h.is_empty())
    {
        return Err("URL must include a host".into());
    }

    // Reject embedded credentials
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL must not contain embedded credentials".into());
    }

    let host = parsed.host().unwrap(); // safe: checked above

    if is_blocked_host(&host) {
        return Err(format!(
            "URL host '{}' is blocked: cloud-provider metadata services and loopback addresses \
             are not allowed as target endpoints",
            host
        ));
    }

    Ok(parsed)
}

/// Returns `true` if the resolved `IpAddr` is a cloud-provider metadata
/// endpoint (including embedded IPv4 forms), ignoring loopback / private ranges.
///
/// Metadata is the one class that is *never* relaxed by any egress policy or
/// test allow-list, so [`crate::egress`] vets allow-listed targets through this.
pub(crate) fn is_cloud_metadata_resolved_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_cloud_metadata_v4(v4),
        std::net::IpAddr::V6(v6) => is_cloud_metadata_v6(v6),
    }
}

/// Returns `true` if the resolved `IpAddr` must be blocked.
///
/// Matches the same policy as [`is_blocked_host`] but operates on a concrete
/// `IpAddr` obtained from DNS resolution rather than the raw URL host token.
pub(crate) fn is_blocked_resolved_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_cloud_metadata_v4(v4) || is_loopback_or_unspecified_v4(v4),
        std::net::IpAddr::V6(v6) => is_cloud_metadata_v6(v6) || is_loopback_or_unspecified_v6(v6),
    }
}

/// The static half of [`validate_resolved_cloud_metadata_url`]: an http(s) URL
/// with a host, no embedded credentials, and a host that is not a cloud-provider
/// metadata service. Resolves nothing.
pub(crate) fn validate_url_not_cloud_metadata_host(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL must not be empty".into());
    }
    let parsed = parse_http_url(trimmed)?;
    if parsed.host().is_none()
        || parsed
            .host_str()
            .is_some_and(|h| h.is_empty())
    {
        return Err("URL must include a host".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL must not contain embedded credentials".into());
    }
    let host = parsed.host().unwrap();
    if is_cloud_metadata_host(&host) {
        return Err(format!(
            "URL host '{}' is blocked: cloud-provider metadata services are not allowed \
             as target endpoints",
            host
        ));
    }
    Ok(parsed)
}

#[cfg(test)]
thread_local! {
    static RESOLUTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many hosts [`validate_resolved_url`] and
/// [`validate_resolved_cloud_metadata_url`] have resolved on this thread.
#[cfg(test)]
pub(crate) fn resolutions_on_this_thread() -> usize {
    RESOLUTIONS.with(std::cell::Cell::get)
}

/// Shared implementation for DNS-aware URL validation.
///
/// When `block_loopback` is `true` the behaviour matches [`validate_resolved_url`]:
/// loopback and unspecified addresses are rejected both statically and after DNS
/// resolution.  When `false` only cloud-provider metadata endpoints are blocked,
/// and loopback / RFC 1918 are allowed — see [`validate_resolved_cloud_metadata_url`].
fn validate_resolved_url_inner(
    raw: &str,
    block_loopback: bool,
) -> Result<Url, String> {
    let parsed = if block_loopback {
        validate_url_not_cloud_metadata(raw)?
    } else {
        validate_url_not_cloud_metadata_host(raw)?
    };

    // IP literals were already validated statically — no DNS to do.
    if matches!(parsed.host(), Some(Host::Ipv4(_) | Host::Ipv6(_))) {
        return Ok(parsed);
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| "URL must include a host".to_string())?;
    let port = parsed
        .port_or_known_default()
        .unwrap_or(80);

    #[cfg(test)]
    RESOLUTIONS.with(|count| count.set(count.get() + 1));
    use std::net::ToSocketAddrs;
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{}': {}", host, e))?
        .collect();

    if addrs.is_empty() {
        return Err(format!("DNS resolution for '{}' returned no addresses", host));
    }

    for socket_addr in addrs {
        let ip = socket_addr.ip();
        let blocked = if block_loopback {
            is_blocked_resolved_ip(ip)
        } else {
            is_cloud_metadata_resolved_ip(ip)
        };
        if blocked {
            let reason = if block_loopback {
                "cloud-provider metadata services and loopback addresses are not allowed as target endpoints"
            } else {
                "cloud-provider metadata services are not allowed as target endpoints"
            };
            return Err(format!("URL host '{}' resolves to blocked address '{}': {}", host, ip, reason));
        }
    }

    Ok(parsed)
}

/// Validate a URL and then verify that every address it resolves to is safe.
///
/// Defense-in-depth layer on top of [`validate_url_not_cloud_metadata`] that
/// guards against DNS rebinding attacks: a hostname that passes the static check
/// could still resolve to a blocked address.
///
/// - Runs [`validate_url_not_cloud_metadata`] first; propagates its error unchanged.
/// - Skips DNS resolution for IP literals (already validated statically).
/// - Resolves the hostname via [`std::net::ToSocketAddrs`] (blocking OS call).
/// - Rejects if **any** resolved address is a cloud metadata endpoint, loopback,
///   or unspecified address.
/// - DNS failures (NXDOMAIN, timeout, …) are returned as errors.
///
/// Returns the parsed [`Url`] on success, or a human-readable error string.
pub fn validate_resolved_url(raw: &str) -> Result<Url, String> {
    validate_resolved_url_inner(raw, true)
}

/// Validate a URL and verify that every address it resolves to is not a
/// cloud-provider metadata endpoint.
///
/// Like [`validate_resolved_url`] but intentionally allows loopback and
/// RFC 1918 private ranges. Use this for endpoints where same-machine or
/// same-VPC access is legitimate, such as a test allow-list entry, but DNS
/// rebinding to a cloud metadata endpoint must still be prevented.
///
/// Blocks: cloud metadata IPs/hostnames (static + DNS), embedded credentials,
/// non-http(s) schemes.
/// Allows: loopback, RFC 1918 private ranges.
///
/// Returns the parsed [`Url`] on success, or a human-readable error string.
pub fn validate_resolved_cloud_metadata_url(raw: &str) -> Result<Url, String> {
    validate_resolved_url_inner(raw, false)
}

pub(crate) fn bdd_oauth_endpoint_allowlist() -> Option<String> {
    if std::env::var("AG_TEST_MODE").as_deref() != Ok("true") {
        return None;
    }
    std::env::var("AG_BDD_OAUTH_ENDPOINT_ALLOWLIST")
        .ok()
        .filter(|value| !value.trim().is_empty())
}

/// Whether `url` is https, or an http URL the BDD exact endpoint allowlist
/// names, which only `AG_TEST_MODE` admits.
pub(crate) fn is_https_or_bdd_allowed(url: &Url) -> bool {
    url.scheme() == "https"
        || bdd_oauth_endpoint_allowlist().is_some_and(|allowlist| {
            parse_oauth_endpoint_allowlist(&allowlist).is_ok_and(|allowed| allowed.contains(url))
        })
}

fn parse_oauth_endpoint_allowlist(raw: &str) -> Result<Vec<Url>, String> {
    raw.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(validate_resolved_cloud_metadata_url)
        .collect()
}

fn validate_oauth_endpoint_url_inner(
    raw: &str,
    exact_allowlist: Option<&str>,
) -> Result<Url, String> {
    match validate_resolved_url(raw) {
        Ok(url) => Ok(url),
        Err(production_error) => {
            let Some(allowlist_raw) = exact_allowlist else {
                return Err(production_error);
            };
            let candidate = validate_resolved_cloud_metadata_url(raw)?;
            let allowed = parse_oauth_endpoint_allowlist(allowlist_raw)?;
            if allowed
                .iter()
                .any(|entry| entry == &candidate)
            {
                Ok(candidate)
            } else {
                Err(format!("{}; the OAuth endpoint is not in the BDD exact endpoint allowlist", production_error))
            }
        }
    }
}

/// Validate an OAuth endpoint URL used by credential delegation.
///
/// Production behavior matches [`validate_resolved_url`]: cloud metadata,
/// loopback, unspecified hosts, bad schemes, embedded credentials, and DNS
/// rebinding to blocked addresses are rejected. BDD real-process tests may set
/// `AG_TEST_MODE=true` with `AG_BDD_OAUTH_ENDPOINT_ALLOWLIST` containing exact
/// loopback endpoint URLs generated by the harness. The allowlist remains exact
/// and still blocks cloud metadata endpoints.
pub fn validate_oauth_endpoint_url(raw: &str) -> Result<Url, String> {
    validate_oauth_endpoint_url_inner(raw, bdd_oauth_endpoint_allowlist().as_deref())
}

/// [`validate_oauth_endpoint_url`] without resolving the host:
/// [`validate_url_not_cloud_metadata`], with the same BDD exact endpoint
/// allowlist fallback, for a check on a request path that must not wait on DNS.
pub fn validate_oauth_endpoint_url_unresolved(raw: &str) -> Result<Url, String> {
    validate_url_not_cloud_metadata(raw).or_else(|production_error| {
        let Some(allowlist_raw) = bdd_oauth_endpoint_allowlist() else {
            return Err(production_error);
        };
        let candidate = validate_url_not_cloud_metadata_host(raw)?;
        if parse_oauth_endpoint_allowlist(&allowlist_raw)?.contains(&candidate) {
            Ok(candidate)
        } else {
            Err(format!("{production_error}; the OAuth endpoint is not in the BDD exact endpoint allowlist"))
        }
    })
}

/// Defense-in-depth check for the forwarding layer. Only blocks cloud metadata
/// endpoints — does NOT block loopback (channels may legitimately target
/// localhost in dev/test environments).
pub fn reject_cloud_metadata_url(raw: &str) -> Result<(), String> {
    let parsed = match Url::parse(raw) {
        Ok(p) => p,
        Err(_) => return Ok(()),
    };

    if let Some(host) = parsed.host()
        && is_cloud_metadata_host(&host)
    {
        return Err(format!(
            "URL host '{}' is blocked: cloud-provider metadata services \
                 are not allowed as target endpoints",
            host
        ));
    }

    Ok(())
}

/// Returns `true` if the IPv4 address is in an RFC 1918 private range
/// or the full 169.254/16 link-local range.
fn is_private_or_link_local_v4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    matches!(
        (a, b),
        // RFC 1918
        (10, _)
        | (172, 16..=31)
        | (192, 168)
        // Full link-local (169.254/16)
        | (169, 254)
    )
}

/// Returns `true` if the IPv6 address is in a range that must not be
/// reachable from a webhook-style outbound call:
/// - Unique-local (fc00::/7)
/// - Link-local (fe80::/10)
/// - The NAT64 local-use prefix (64:ff9b:1::/48), which translates only
///   non-global IPv4 addresses
/// - Private/link-local IPv4 in a form [`embedded_ipv4`] decodes
fn is_private_or_link_local_v6(ip: std::net::Ipv6Addr) -> bool {
    let [a, b, ..] = ip.octets();
    // fc00::/7 (unique-local)
    if a & 0xfe == 0xfc {
        return true;
    }
    // fe80::/10 (link-local)
    if a == 0xfe && (b & 0xc0) == 0x80 {
        return true;
    }
    if matches!(ip.segments(), [0x64, 0xff9b, 1, ..]) {
        return true;
    }
    embedded_ipv4(ip).is_some_and(is_private_or_link_local_v4)
}

/// Strict SSRF validator for webhook-style outbound endpoints
/// (X402Proxy, MppProxy, Slack webhooks, …).
///
/// Rejects everything `validate_url_not_cloud_metadata` rejects, and also
/// blocks all private network ranges that have no legitimate use in an
/// externally-reachable payment / webhook target:
///
/// - RFC 1918 private ranges (10/8, 172.16/12, 192.168/16)
/// - Full IPv4 link-local (169.254/16, including metadata IPs)
/// - The shared (100.64/10), benchmarking (198.18/15) and reserved (240/4) ranges
/// - IPv6 unique-local (fc00::/7)
/// - IPv6 link-local (fe80::/10)
/// - IPv4-mapped, 6to4 and NAT64 forms of any of the above
///
/// Returns the parsed [`Url`] on success, or a human-readable error string.
pub fn validate_webhook_url(raw: &str) -> Result<Url, String> {
    // Run the base check first (cloud metadata + loopback + scheme + credentials)
    let parsed = validate_url_not_cloud_metadata(raw)?;

    let host = parsed.host().unwrap(); // safe: validate_url_not_cloud_metadata verified host exists

    let blocked = match &host {
        Host::Ipv4(ip) => is_private_or_link_local_v4(*ip) || is_non_public_v4(*ip),
        Host::Ipv6(ip) => is_private_or_link_local_v6(*ip) || embedded_ipv4(*ip).is_some_and(is_non_public_v4),
        Host::Domain(_) => false,
    };

    if blocked {
        return Err(format!(
            "URL host '{}' is blocked: private, link-local and non-public addresses \
             are not allowed as webhook or payment proxy endpoints",
            host
        ));
    }

    Ok(parsed)
}

/// Returns `true` if the resolved `IpAddr` must be blocked for a webhook target.
///
/// Combines the base block-list of [`is_blocked_resolved_ip`] (cloud metadata +
/// loopback) with the private/link-local ranges and the [non-public
/// ranges](is_non_public_v4) that have no legitimate use for
/// externally-reachable webhook endpoints.
pub(crate) fn is_blocked_resolved_webhook_ip(ip: std::net::IpAddr) -> bool {
    if is_blocked_resolved_ip(ip) {
        return true;
    }
    match ip {
        std::net::IpAddr::V4(v4) => is_private_or_link_local_v4(v4) || is_non_public_v4(v4),
        std::net::IpAddr::V6(v6) => is_private_or_link_local_v6(v6) || embedded_ipv4(v6).is_some_and(is_non_public_v4),
    }
}

/// Returns `true` if the IPv4 address is in a range no public host is reached
/// at: the shared address space `100.64.0.0/10` (carrier-grade NAT, and overlay
/// networks such as Tailscale), the benchmarking range `198.18.0.0/15`, and the
/// reserved `240.0.0.0/4`, broadcast included. Only the strict webhook policy
/// refuses these; whether a host is local is decided without them.
fn is_non_public_v4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    is_shared_address_space_v4(ip) || (a == 198 && (b & 0xfe) == 18) || a >= 240
}

/// DNS-aware strict SSRF validator for webhook-style outbound endpoints.
///
/// Combines [`validate_webhook_url`] (static checks) with DNS resolution,
/// closing the gap where a domain passes static checks but resolves to a
/// private or cloud-metadata address (DNS rebinding / split-horizon attack).
///
/// Blocks everything [`validate_webhook_url`] blocks, plus any domain that
/// resolves to:
/// - Cloud metadata IPs / hostnames
/// - Loopback / unspecified addresses
/// - RFC 1918 private ranges (10/8, 172.16/12, 192.168/16)
/// - Full IPv4 link-local (169.254/16)
/// - The shared (100.64/10), benchmarking (198.18/15) and reserved (240/4) ranges
/// - IPv6 unique-local (fc00::/7) and link-local (fe80::/10)
/// - IPv4-mapped, 6to4 and NAT64 forms of any of the above
///
/// DNS failures (NXDOMAIN, timeout, empty response) are returned as errors.
///
/// Returns the parsed [`Url`] on success, or a human-readable error string.
pub fn validate_resolved_webhook_url(raw: &str) -> Result<Url, String> {
    // Static checks first (IP literals, scheme, credentials, private ranges).
    let parsed = validate_webhook_url(raw)?;

    // IP literals were fully validated statically — no DNS needed.
    if matches!(parsed.host(), Some(Host::Ipv4(_) | Host::Ipv6(_))) {
        return Ok(parsed);
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| "URL must include a host".to_string())?;
    let port = parsed
        .port_or_known_default()
        .unwrap_or(80);

    use std::net::ToSocketAddrs;
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{}': {}", host, e))?
        .collect();

    if addrs.is_empty() {
        return Err(format!("DNS resolution for '{}' returned no addresses", host));
    }

    for socket_addr in addrs {
        let ip = socket_addr.ip();
        if is_blocked_resolved_webhook_ip(ip) {
            return Err(format!(
                "URL host '{}' resolves to blocked address '{}': private, link-local, and \
                 cloud-provider metadata addresses are not allowed as webhook endpoints",
                host, ip
            ));
        }
    }

    Ok(parsed)
}

// ── Locality ────────────────────────────────────────────────────────────────

/// The lower-case form of a host name, without a trailing dot.
fn normalised_host_name(domain: &str) -> String {
    let lower = domain.to_ascii_lowercase();
    match lower.strip_suffix('.') {
        Some(stripped) => stripped.to_string(),
        None => lower,
    }
}

/// Returns `true` if only this machine can reach `host`: `localhost` or a
/// `*.localhost` name, or a loopback or unspecified address, also in a form
/// [`embedded_ipv4`] decodes. A host name is not resolved.
fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(ip) => is_loopback_or_unspecified_v4(*ip),
        Host::Ipv6(ip) => is_loopback_or_unspecified_v6(*ip),
        Host::Domain(domain) => is_loopback_host_name(domain),
    }
}

/// Returns `true` if `host` is `localhost` or a `*.localhost` name, in any case and
/// with or without a trailing root dot. An address is not a name, so `127.0.0.1` is not.
pub fn is_loopback_host_name(host: &str) -> bool {
    let h = normalised_host_name(host);
    h == "localhost" || h.ends_with(".localhost")
}

/// The scheme other gateways and mediators fetch a did:webvh on `host` with: `http`
/// for a `localhost` or `*.localhost` name, as `didwebvh-rs` does under
/// `HostPolicy::AllowPrivate`, and `https` for every other host, loopback and private
/// addresses included. A did:web is always fetched over `https`, whatever its host.
pub fn did_webvh_fetch_scheme(host: &str) -> &'static str {
    if is_loopback_host_name(host) {
        "http"
    } else {
        "https"
    }
}

/// Returns `true` if `host` is only reachable from this machine or its private
/// network: a [loopback host](is_loopback_host), or an RFC 1918, link-local or
/// unique-local address, also in a form [`embedded_ipv4`] decodes. A host name is
/// not resolved.
fn is_local_host(host: &Host<&str>) -> bool {
    is_loopback_host(host)
        || match host {
            Host::Ipv4(ip) => is_private_or_link_local_v4(*ip),
            Host::Ipv6(ip) => is_private_or_link_local_v6(*ip),
            Host::Domain(_) => false,
        }
}

/// Returns `true` if the IPv4 address is in the shared address space
/// `100.64.0.0/10` (RFC 6598), which carrier-grade NAT and overlay networks such
/// as Tailscale hand out.
fn is_shared_address_space_v4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && (b & 0xc0) == 64
}

/// Returns `true` if a DID domain's `host` is likely out of a hosted mediator's
/// reach: a [local host](is_local_host), an address in the shared address space
/// `100.64.0.0/10`, or an mDNS `*.local` name. For DID domains only: no egress
/// check treats the shared address space or `*.local` as local (the strict
/// policy refuses the shared address space as [non-public](is_non_public_v4)).
fn is_likely_local_did_host(host: &Host<&str>) -> bool {
    is_local_host(host)
        || match host {
            Host::Ipv4(ip) => is_shared_address_space_v4(*ip),
            Host::Ipv6(ip) => embedded_ipv4(*ip).is_some_and(is_shared_address_space_v4),
            Host::Domain(domain) => normalised_host_name(domain).ends_with(".local"),
        }
}

/// Whether the host of a DID domain, the `host[:port]` a did:web or did:webvh
/// names (e.g. `localhost:8451`, `[::1]:80`, `10.0.0.5`), passes `is_host`. The
/// port may be percent-encoded as in the DID (`localhost%3A8451`), and a path after
/// the host is ignored. A value that is not a host never passes.
fn did_domain_host_is(
    domain: &str,
    is_host: fn(&Host<&str>) -> bool,
) -> bool {
    let decoded = domain
        .trim()
        .replace("%3A", ":")
        .replace("%3a", ":");
    let authority = decoded
        .split('/')
        .next()
        .unwrap_or_default();
    if authority.is_empty() {
        return false;
    }
    Url::parse(&format!("http://{authority}"))
        .ok()
        .is_some_and(|url| {
            url.host()
                .is_some_and(|host| is_host(&host))
        })
}

/// Whether a DID domain is on this machine only: `localhost`, a `*.localhost`
/// name, or a loopback or unspecified address, with or without a port. Nothing
/// off this machine can fetch a DID document served there.
pub(crate) fn is_loopback_did_domain(domain: &str) -> bool {
    did_domain_host_is(domain, is_loopback_host)
}

/// Whether a DID domain's host is a `localhost` or `*.localhost` name, where a
/// did:webvh is fetched over HTTP ([`did_webvh_fetch_scheme`]) but a did:web over
/// HTTPS. The gateway's own did:webvh needs `did.domain` on its HTTP listener, so a
/// did:web there is fetched over HTTPS from a plain-HTTP port and never resolves.
pub(crate) fn is_loopback_name_did_domain(domain: &str) -> bool {
    did_domain_host_is(domain, |host| matches!(host, Host::Domain(name) if is_loopback_host_name(name)))
}

/// Whether `raw`, an absolute URL, names a [local](is_local_url) IP address, or exactly the name
/// `localhost`, in any case and with or without a trailing root dot. Unlike [`is_local_url`] it
/// takes no other name, a `*.localhost` one included: a name is not resolved here, and a resolver
/// may answer one with any address.
pub(crate) fn is_local_address_url(raw: &str) -> bool {
    Url::parse(raw)
        .ok()
        .is_some_and(|url| match url.host() {
            Some(Host::Domain(name)) => normalised_host_name(name) == "localhost",
            Some(host) => is_local_host(&host),
            None => false,
        })
}

/// Whether a DID domain is likely out of a hosted mediator's reach: a
/// [loopback DID domain](is_loopback_did_domain), a private, link-local,
/// unique-local or shared (`100.64.0.0/10`) address, or an mDNS `*.local` name.
/// Nothing is resolved: a public-looking name that only a local resolver knows
/// counts as public.
pub(crate) fn is_local_did_domain(domain: &str) -> bool {
    did_domain_host_is(domain, is_likely_local_did_host)
}

/// Whether `raw`, an absolute URL such as a mediator's endpoint, names a host on
/// this machine or a private network: `localhost`, a `*.localhost` name, or a
/// loopback, unspecified, private, link-local or unique-local address. A URL that
/// does not parse or has no host is not local.
pub(crate) fn is_local_url(raw: &str) -> bool {
    Url::parse(raw)
        .ok()
        .is_some_and(|url| {
            url.host()
                .is_some_and(|host| is_local_host(&host))
        })
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #[test]
    fn the_strict_policy_refuses_shared_benchmarking_and_reserved_ipv4() {
        for ip in ["100.64.0.1", "100.127.255.254", "198.18.0.1", "198.19.255.255", "240.0.0.1", "255.255.255.255"] {
            let v4: std::net::Ipv4Addr = ip.parse().unwrap();
            assert!(is_blocked_resolved_webhook_ip(v4.into()), "{ip}");
            assert!(is_blocked_resolved_webhook_ip(v4.to_ipv6_mapped().into()), "{ip} mapped");
            assert!(validate_webhook_url(&format!("https://{ip}/hook")).is_err(), "{ip}");
        }
        for ip in ["100.63.255.255", "100.128.0.1", "198.17.255.255", "198.20.0.1", "8.8.8.8"] {
            let v4: std::net::Ipv4Addr = ip.parse().unwrap();
            assert!(!is_blocked_resolved_webhook_ip(v4.into()), "{ip}");
            assert!(validate_webhook_url(&format!("https://{ip}/hook")).is_ok(), "{ip}");
        }
    }

    use super::*;

    // ── helpers ──────────────────────────────────────────────────────────

    fn must_block(url: &str) {
        let result = validate_url_not_cloud_metadata(url);
        assert!(result.is_err(), "Expected '{}' to be blocked, but it was allowed", url);
    }

    fn must_allow(url: &str) {
        let result = validate_url_not_cloud_metadata(url);
        assert!(result.is_ok(), "Expected '{}' to be allowed, but got error: {}", url, result.unwrap_err());
    }

    #[test]
    fn a_resolved_cloud_metadata_address_is_recognised_in_every_form() {
        use std::net::IpAddr;
        let metadata: Vec<IpAddr> = CLOUD_METADATA_IPV4
            .iter()
            .map(|ip| IpAddr::V4(*ip))
            .chain(
                [
                    "fd00:ec2::254",
                    "::ffff:169.254.169.254",
                    "::ffff:100.100.100.200",
                    "2002:a9fe:a9fe::1",
                    "64:ff9b::a9fe:a9fe",
                ]
                .map(|ip| ip.parse().unwrap()),
            )
            .collect();
        assert_eq!(metadata.len(), 9);
        for ip in metadata {
            assert!(is_cloud_metadata_resolved_ip(ip), "{ip} must be a metadata address");
        }
        for ip in ["127.0.0.1", "::1", "10.0.0.1", "169.254.1.1"] {
            assert!(!is_cloud_metadata_resolved_ip(ip.parse().unwrap()), "{ip} must not be a metadata address");
        }
    }

    // ── Cloud metadata IPs ──────────────────────────────────────────────

    #[test]
    fn blocks_aws_metadata_ip() {
        must_block("http://169.254.169.254/latest/meta-data/");
        must_block("https://169.254.169.254/");
        must_block("http://169.254.169.254:80/");
    }

    #[test]
    fn blocks_aws_ecs_metadata_ip() {
        must_block("http://169.254.170.2/v2/credentials/uid");
    }

    #[test]
    fn blocks_oracle_cloud_metadata_ip() {
        must_block("http://192.0.0.192/latest/");
        must_block("http://192.0.0.192/latest/meta-data/");
    }

    #[test]
    fn blocks_alibaba_cloud_metadata_ip() {
        must_block("http://100.100.100.200/latest/meta-data/");
        must_block("http://100.100.100.200/latest/meta-data/instance-id");
    }

    #[test]
    fn blocks_aws_ipv6_metadata() {
        must_block("http://[fd00:ec2::254]/latest/meta-data/");
    }

    // ── Cloud metadata hostnames ────────────────────────────────────────

    #[test]
    fn blocks_gcp_metadata_hostname() {
        must_block("http://metadata.google.internal/computeMetadata/v1/");
        must_block("http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token");
    }

    #[test]
    fn blocks_gcp_metadata_short_hostname() {
        must_block("http://metadata/computeMetadata/v1/");
    }

    #[test]
    fn blocks_gcp_metadata_case_insensitive() {
        must_block("http://Metadata.Google.Internal/computeMetadata/v1/");
        must_block("http://METADATA/computeMetadata/v1/");
    }

    // ── Loopback / unspecified ──────────────────────────────────────────

    #[test]
    fn blocks_localhost() {
        must_block("http://localhost/");
        must_block("http://localhost:8080/api");
        must_block("http://sub.localhost/");
    }

    #[test]
    fn blocks_ipv4_loopback() {
        must_block("http://127.0.0.1/");
        must_block("http://127.0.0.1:3000/");
        must_block("http://127.255.255.255/");
    }

    #[test]
    fn blocks_ipv6_loopback() {
        must_block("http://[::1]/");
        must_block("http://[::1]:8080/");
    }

    #[test]
    fn blocks_unspecified() {
        must_block("http://0.0.0.0/");
        must_block("http://[::]/");
    }

    // ── IPv4-mapped IPv6 ────────────────────────────────────────────────

    #[test]
    fn blocks_ipv4_mapped_metadata() {
        must_block("http://[::ffff:169.254.169.254]/");
        must_block("http://[::ffff:127.0.0.1]/");
        must_block("http://[::ffff:192.0.0.192]/");
        must_block("http://[::ffff:100.100.100.200]/");
    }

    // ── 6to4 and NAT64 IPv6 ─────────────────────────────────────────────

    #[test]
    fn embedded_ipv4_decodes_the_mapped_6to4_and_nat64_forms_only() {
        let decode = |ip: &str| embedded_ipv4(ip.parse().unwrap());
        let v4 = |a, b, c, d| Some(std::net::Ipv4Addr::new(a, b, c, d));
        assert_eq!(decode("::ffff:169.254.169.254"), v4(169, 254, 169, 254));
        assert_eq!(decode("2002:a9fe:a9fe::1"), v4(169, 254, 169, 254));
        assert_eq!(decode("2002:a00:1:5::9"), v4(10, 0, 0, 1));
        assert_eq!(decode("64:ff9b::a9fe:a9fe"), v4(169, 254, 169, 254));
        assert_eq!(decode("64:ff9b::c0a8:101"), v4(192, 168, 1, 1));
        assert_eq!(decode("64:ff9b:1::a9fe:a9fe"), v4(169, 254, 169, 254));
        for ip in ["2001:db8::a9fe:a9fe", "64:ff9b:1:1::a9fe:a9fe", "2003:a9fe:a9fe::1", "::1", "fe80::1"] {
            assert_eq!(decode(ip), None, "{ip} carries no IPv4 address");
        }
    }

    #[test]
    fn blocks_6to4_and_nat64_metadata_and_loopback() {
        must_block("http://[2002:a9fe:a9fe::1]/latest/meta-data/");
        must_block("http://[64:ff9b::a9fe:a9fe]/latest/meta-data/");
        must_block("http://[64:ff9b::6464:64c8]/");
        must_block("http://[2002:7f00:1::]/");
        must_block("http://[64:ff9b::7f00:1]/");
        must_block("http://[64:ff9b:1::a9fe:a9fe]/latest/meta-data/");
        must_block("http://[2002::]/");
        must_block("http://[64:ff9b::]/");
        forwarding_must_block("http://[2002:a9fe:a9fe::1]/latest/meta-data/");
        forwarding_must_block("http://[64:ff9b::a9fe:a9fe]/latest/meta-data/");
    }

    #[test]
    fn allows_6to4_and_nat64_addresses_of_public_ipv4() {
        must_allow("http://[2002:102:304::1]/");
        must_allow("http://[64:ff9b::102:304]/");
        forwarding_must_allow("http://[64:ff9b::102:304]/");
    }

    // ── Numeric obfuscation (url crate normalizes to dotted-decimal) ───

    #[test]
    fn blocks_decimal_integer_metadata_ip() {
        // 169.254.169.254 == 2852039166 in decimal
        // The `url` crate parses http://2852039166/ as http://169.254.169.254/
        must_block("http://2852039166/latest/meta-data/");
    }

    #[test]
    fn blocks_hex_metadata_ip() {
        // 169.254.169.254 == 0xa9fea9fe
        must_block("http://0xa9fea9fe/latest/meta-data/");
    }

    #[test]
    fn blocks_octal_metadata_ip() {
        // 169.254.169.254 in octal = 0251.0376.0251.0376
        must_block("http://0251.0376.0251.0376/");
    }

    #[test]
    fn blocks_decimal_loopback() {
        // 127.0.0.1 == 2130706433
        must_block("http://2130706433/");
    }

    // ── Private RFC 1918 IPs MUST pass ──────────────────────────────────

    #[test]
    fn allows_rfc1918_class_a() {
        must_allow("http://10.0.1.5/api/v1/agent");
        must_allow("http://10.255.255.255:8080/");
    }

    #[test]
    fn allows_rfc1918_class_b() {
        must_allow("http://172.16.0.1/");
        must_allow("http://172.20.0.1:3000/");
        must_allow("http://172.31.255.255/");
    }

    #[test]
    fn allows_rfc1918_class_c() {
        must_allow("http://192.168.1.1/");
        must_allow("http://192.168.0.100:443/");
    }

    // ── Public URLs MUST pass ───────────────────────────────────────────

    #[test]
    fn allows_public_urls() {
        must_allow("https://api.example.com/v1/agent");
        must_allow("http://my-agent.internal.company.io:8080/");
        must_allow("https://1.2.3.4/api");
    }

    #[test]
    fn allows_http_scheme() {
        must_allow("http://agent.vpc.local:8000/");
    }

    // ── Embedded credentials blocked ────────────────────────────────────

    #[test]
    fn blocks_embedded_credentials() {
        must_block("http://user:pass@example.com/");
        must_block("https://admin:secret@10.0.0.1/");
    }

    // ── Misc edge cases ─────────────────────────────────────────────────

    #[test]
    fn rejects_empty_url() {
        must_block("");
        must_block("   ");
    }

    #[test]
    fn rejects_non_http_schemes() {
        must_block("ftp://example.com/");
        must_block("file:///etc/passwd");
        must_block("gopher://evil.com/");
    }

    #[test]
    fn allows_non_metadata_link_local() {
        // 169.254.x.x that are NOT 169.254.169.254 or 169.254.170.2
        // are link-local but not metadata — we allow them since the goal
        // is blocking cloud metadata, not all link-local traffic.
        must_allow("http://169.254.1.1/");
    }

    // ── Error messages never repeat the URL ─────────────────────────────

    const SECRET: &str = "s3cr3t-token";

    fn every_validator(raw: &str) -> Vec<Result<Url, String>> {
        vec![
            validate_url_not_cloud_metadata(raw),
            validate_resolved_url(raw),
            validate_resolved_cloud_metadata_url(raw),
            validate_webhook_url(raw),
            validate_resolved_webhook_url(raw),
        ]
    }

    #[test]
    fn an_unparsable_url_is_refused_without_repeating_it() {
        for result in every_validator(&format!("not a url {SECRET}")) {
            let error = result.expect_err("refused");
            assert!(error.starts_with("Invalid URL: "), "{error}");
            assert!(!error.contains(SECRET), "{error}");
        }
    }

    #[test]
    fn a_scheme_other_than_http_is_refused_without_repeating_it() {
        for result in every_validator(&format!("{SECRET}:rest")) {
            let error = result.expect_err("refused");
            assert_eq!(error, "URL scheme must be http or https");
        }
    }

    #[test]
    fn a_blocked_host_is_named_without_the_path_or_query() {
        let loopback = format!("http://127.0.0.1/services/{SECRET}?token={SECRET}");
        let private = format!("http://10.0.0.1/services/{SECRET}?token={SECRET}");
        for result in [
            validate_url_not_cloud_metadata(&loopback),
            validate_resolved_url(&loopback),
            validate_webhook_url(&private),
            validate_resolved_webhook_url(&private),
        ] {
            let error = result.expect_err("refused");
            assert!(error.contains("URL host '"), "{error}");
            assert!(!error.contains(SECRET), "{error}");
        }
    }

    #[test]
    fn an_oauth_endpoint_outside_the_bdd_allowlist_is_refused_without_repeating_it() {
        let error = validate_oauth_endpoint_url_inner(
            &format!("http://127.0.0.1:8081/token?key={SECRET}"),
            Some("http://127.0.0.1:8080/token"),
        )
        .expect_err("refused");

        assert!(error.contains("is not in the BDD exact endpoint allowlist"), "{error}");
        assert!(!error.contains(SECRET), "{error}");
    }

    #[test]
    fn oauth_endpoint_blocks_loopback_by_default() {
        let result = validate_oauth_endpoint_url_inner("http://127.0.0.1:8080/token", None);
        assert!(result.is_err(), "expected OAuth endpoint loopback URL to be blocked by default");
    }

    #[test]
    fn oauth_endpoint_allows_exact_bdd_allowlist_match() {
        let result = validate_oauth_endpoint_url_inner(
            "http://127.0.0.1:8080/token",
            Some("http://127.0.0.1:8080/authorize,http://127.0.0.1:8080/token"),
        );
        assert!(result.is_ok(), "expected exact BDD OAuth endpoint URL to be allowed: {result:?}");
    }

    #[test]
    fn oauth_endpoint_rejects_loopback_not_in_exact_bdd_allowlist() {
        let result = validate_oauth_endpoint_url_inner(
            "http://127.0.0.1:8081/token",
            Some("http://127.0.0.1:8080/authorize,http://127.0.0.1:8080/token"),
        );
        assert!(result.is_err(), "expected non-allowlisted OAuth endpoint URL to be blocked");
    }

    #[test]
    fn oauth_endpoint_still_blocks_cloud_metadata_for_bdd_allowlist() {
        let result = validate_oauth_endpoint_url_inner(
            "http://169.254.169.254/latest/meta-data/",
            Some("http://169.254.169.254/latest/meta-data/"),
        );
        assert!(result.is_err(), "expected BDD OAuth endpoint cloud metadata URL to stay blocked");
    }

    // ── Forwarding layer (reject_cloud_metadata_url) ────────────────────

    fn forwarding_must_block(url: &str) {
        let result = reject_cloud_metadata_url(url);
        assert!(result.is_err(), "Expected '{}' to be blocked at forwarding, but it was allowed", url);
    }

    fn forwarding_must_allow(url: &str) {
        let result = reject_cloud_metadata_url(url);
        assert!(
            result.is_ok(),
            "Expected '{}' to be allowed at forwarding, but got error: {}",
            url,
            result.unwrap_err()
        );
    }

    #[test]
    fn forwarding_blocks_metadata_ips() {
        forwarding_must_block("http://169.254.169.254/latest/meta-data/");
        forwarding_must_block("http://192.0.0.192/latest/");
        forwarding_must_block("http://100.100.100.200/latest/meta-data/");
        forwarding_must_block("http://metadata.google.internal/computeMetadata/v1/");
        forwarding_must_block("http://[fd00:ec2::254]/latest/meta-data/");
    }

    #[test]
    fn forwarding_allows_localhost() {
        forwarding_must_allow("http://127.0.0.1:8080/sse");
        forwarding_must_allow("http://localhost:3000/api");
        forwarding_must_allow("http://[::1]:8080/");
    }

    #[test]
    fn forwarding_allows_private_ips() {
        forwarding_must_allow("http://10.0.1.5/api");
        forwarding_must_allow("http://192.168.1.1:8080/");
    }

    // ── DNS-aware forwarding guard (validate_resolved_cloud_metadata_url) ──
    // The proxy-forward sinks (proxy/handler.rs, proxy/outbound_handler.rs) now
    // use this validator: fail-closed on a bad URL, block a host that resolves to
    // cloud metadata, but still allow the operator-configured loopback / RFC 1918
    // forwards that the static `reject_cloud_metadata_url` used to permit.

    #[test]
    fn resolved_forwarding_guard_fails_closed_on_unparseable_url() {
        // `reject_cloud_metadata_url` returned Ok(()) here (fail-open); the new
        // guard must reject.
        assert!(validate_resolved_cloud_metadata_url("not a url").is_err());
        assert!(validate_resolved_cloud_metadata_url("").is_err());
        assert!(validate_resolved_cloud_metadata_url("ftp://example.com/").is_err());
    }

    #[test]
    fn resolved_forwarding_guard_blocks_metadata_literals() {
        assert!(validate_resolved_cloud_metadata_url("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_resolved_cloud_metadata_url("http://metadata.google.internal/computeMetadata/v1/").is_err());
    }

    #[test]
    fn resolved_forwarding_guard_allows_loopback_and_private() {
        // Operator-configured localhost sidecars / same-VPC upstreams must still work.
        assert!(validate_resolved_cloud_metadata_url("http://127.0.0.1:8080/sse").is_ok());
        assert!(validate_resolved_cloud_metadata_url("http://10.0.1.5/api").is_ok());
        assert!(validate_resolved_cloud_metadata_url("http://192.168.1.1:8080/").is_ok());
    }

    // ── Trailing-dot FQDN bypass ────────────────────────────────────────

    #[test]
    fn blocks_trailing_dot_metadata_hostname() {
        must_block("http://metadata.google.internal./computeMetadata/v1/");
        must_block("http://metadata./computeMetadata/v1/");
        must_block("http://Metadata.Google.Internal./computeMetadata/v1/");
    }

    #[test]
    fn blocks_trailing_dot_localhost() {
        must_block("http://localhost./");
        must_block("http://LOCALHOST./");
        must_block("http://sub.localhost./");
    }

    #[test]
    fn forwarding_blocks_trailing_dot_metadata() {
        forwarding_must_block("http://metadata.google.internal./computeMetadata/v1/");
        forwarding_must_block("http://metadata./computeMetadata/v1/");
        forwarding_must_block("http://Metadata.Google.Internal./");
    }

    // ── validate_webhook_url ─────────────────────────────────────────────────

    fn webhook_must_block(url: &str) {
        let result = validate_webhook_url(url);
        assert!(result.is_err(), "Expected webhook '{}' to be blocked, but it was allowed", url);
    }

    fn webhook_must_allow(url: &str) {
        let result = validate_webhook_url(url);
        assert!(result.is_ok(), "Expected webhook '{}' to be allowed, but got error: {}", url, result.unwrap_err());
    }

    #[test]
    fn webhook_blocks_rfc1918_class_a() {
        webhook_must_block("http://10.0.0.1/pay");
        webhook_must_block("http://10.255.255.255:8080/api");
    }

    #[test]
    fn webhook_blocks_rfc1918_class_b() {
        webhook_must_block("http://172.16.0.1/pay");
        webhook_must_block("http://172.31.255.255/api");
    }

    #[test]
    fn webhook_blocks_rfc1918_class_c() {
        webhook_must_block("http://192.168.1.100/pay");
        webhook_must_block("http://192.168.0.1:443/");
    }

    #[test]
    fn webhook_blocks_full_link_local_range() {
        webhook_must_block("http://169.254.1.1/");
        webhook_must_block("http://169.254.169.254/latest/meta-data/");
        webhook_must_block("http://169.254.170.2/v2/credentials/");
    }

    #[test]
    fn webhook_blocks_ipv6_unique_local() {
        webhook_must_block("http://[fc00::1]/pay");
        webhook_must_block("http://[fd12:3456:789a::1]/pay");
    }

    #[test]
    fn webhook_blocks_ipv6_link_local() {
        webhook_must_block("http://[fe80::1]/pay");
        webhook_must_block("http://[fe80::1%2512]/pay");
    }

    #[test]
    fn webhook_blocks_loopback_and_metadata() {
        webhook_must_block("http://127.0.0.1/pay");
        webhook_must_block("http://localhost/pay");
        webhook_must_block("http://169.254.169.254/latest/meta-data/");
    }

    #[test]
    fn webhook_blocks_embedded_credentials() {
        webhook_must_block("http://user:pass@payments.example.com/");
    }

    #[test]
    fn webhook_blocks_non_http_schemes() {
        webhook_must_block("file:///etc/passwd");
        webhook_must_block("ftp://example.com/");
    }

    #[test]
    fn webhook_inherits_base_blocks() {
        webhook_must_block("http://169.254.169.254/latest/meta-data/");
        webhook_must_block("http://127.0.0.1/");
        webhook_must_block("http://localhost/");
        webhook_must_block("http://0.0.0.0/");
        webhook_must_block("file:///etc/passwd");
        webhook_must_block("http://user:pass@example.com/");
    }

    #[test]
    fn webhook_allows_public_urls() {
        webhook_must_allow("https://api.payments.example.com/v1/pay");
        webhook_must_allow("http://1.2.3.4/api");
        webhook_must_allow("https://payments.example.com/webhook");
        webhook_must_allow("https://hooks.slack.com/services/T00/B00/xxx");
        webhook_must_allow("http://my-webhook.example.com/hook");
    }

    #[test]
    fn webhook_blocks_ipv4_mapped_private() {
        webhook_must_block("http://[::ffff:10.0.0.1]/hook");
        webhook_must_block("http://[::ffff:192.168.1.1]/hook");
        webhook_must_block("http://[::ffff:172.16.0.1]/hook");
    }

    #[test]
    fn webhook_blocks_6to4_and_nat64_private_and_metadata() {
        webhook_must_block("http://[2002:a00:1::1]/pay");
        webhook_must_block("http://[2002:c0a8:101::1]/hook");
        webhook_must_block("http://[64:ff9b::ac10:1]/hook");
        webhook_must_block("http://[2002:a9fe:a9fe::1]/latest/meta-data/");
        webhook_must_block("http://[64:ff9b::a9fe:a9fe]/latest/meta-data/");
        webhook_must_block("http://[64:ff9b:1::a00:1]/hook");
        webhook_must_block("http://[64:ff9b:1:ab::102:304]/hook");
        webhook_must_allow("http://[2002:102:304::1]/hook");
        webhook_must_allow("http://[64:ff9b::102:304]/hook");
    }

    #[test]
    fn resolved_6to4_and_nat64_addresses_are_classified_by_their_ipv4() {
        let ip = |s: &str| -> std::net::IpAddr { s.parse().unwrap() };
        assert!(is_blocked_resolved_ip(ip("64:ff9b::7f00:1")));
        assert!(is_blocked_resolved_ip(ip("2002::")));
        assert!(is_blocked_resolved_ip(ip("64:ff9b::")));
        assert!(!is_blocked_resolved_ip(ip("2002:a00:1::1")));
        assert!(is_blocked_resolved_webhook_ip(ip("2002:a00:1::1")));
        assert!(is_blocked_resolved_webhook_ip(ip("64:ff9b::c0a8:101")));
        assert!(!is_blocked_resolved_webhook_ip(ip("64:ff9b::102:304")));
    }

    // ── validate_resolved_webhook_url ────────────────────────────────────────

    fn resolved_webhook_must_block(url: &str) {
        let result = validate_resolved_webhook_url(url);
        assert!(result.is_err(), "Expected resolved-webhook '{}' to be blocked, but it was allowed", url);
    }

    fn resolved_webhook_must_allow(url: &str) {
        let result = validate_resolved_webhook_url(url);
        assert!(
            result.is_ok(),
            "Expected resolved-webhook '{}' to be allowed, but got error: {}",
            url,
            result.unwrap_err()
        );
    }

    #[test]
    fn resolved_webhook_blocks_ip_literal_metadata() {
        resolved_webhook_must_block("http://169.254.169.254/latest/meta-data/");
        resolved_webhook_must_block("http://[fd00:ec2::254]/latest/meta-data/");
    }

    #[test]
    fn resolved_webhook_blocks_ip_literal_loopback() {
        resolved_webhook_must_block("http://127.0.0.1/hook");
        resolved_webhook_must_block("http://[::1]/hook");
    }

    #[test]
    fn resolved_webhook_blocks_ip_literal_private() {
        resolved_webhook_must_block("http://10.0.0.1/hook");
        resolved_webhook_must_block("http://192.168.1.1/hook");
        resolved_webhook_must_block("http://172.16.0.1/hook");
        resolved_webhook_must_block("http://[fc00::1]/hook");
        resolved_webhook_must_block("http://[fe80::1]/hook");
    }

    #[test]
    fn resolved_webhook_blocks_ip_literal_link_local() {
        resolved_webhook_must_block("http://169.254.1.1/hook");
    }

    #[test]
    fn resolved_webhook_blocks_embedded_credentials() {
        resolved_webhook_must_block("http://user:pass@payments.example.com/");
    }

    #[test]
    fn resolved_webhook_blocks_non_http_schemes() {
        resolved_webhook_must_block("file:///etc/passwd");
        resolved_webhook_must_block("ftp://example.com/");
    }

    #[test]
    fn resolved_webhook_allows_public_ip_literal() {
        resolved_webhook_must_allow("https://1.2.3.4/hook");
        resolved_webhook_must_allow("http://8.8.8.8/hook");
    }

    #[test]
    fn resolved_webhook_resolves_and_allows_public_domain() {
        // Resolves to public IPs — must pass.
        resolved_webhook_must_allow("https://example.com/hook");
    }

    #[test]
    fn resolved_webhook_rejects_localhost_domain() {
        // localhost resolves to 127.0.0.1 — blocked by base check before DNS.
        resolved_webhook_must_block("http://localhost/hook");
    }

    // ── locality ─────────────────────────────────────────────────────────

    /// DID domains only this machine can reach.
    const LOOPBACK_DID_DOMAINS: &[&str] = &[
        "localhost",
        "localhost:8451",
        "localhost%3A8451",
        "localhost%3a8451",
        "LOCALHOST.:8451",
        "foo.localhost",
        "gw.foo.localhost:9000",
        "127.0.0.1:9000",
        "127.8.9.10",
        "0.0.0.0",
        "[::1]:80",
        "[::]",
        "[::ffff:127.0.0.1]",
        "localhost:8451/gateway",
    ];

    /// DID domains on a private, link-local, unique-local or shared network, or an
    /// mDNS name: likely out of a hosted mediator's reach, but not loopback.
    const PRIVATE_DID_DOMAINS: &[&str] = &[
        "10.0.0.5",
        "172.16.4.1:8443",
        "192.168.1.2",
        "192.168.1.2%3A9000",
        "169.254.10.10",
        "[fd00::1]:443",
        "[fe80::1]",
        "[::ffff:192.168.1.2]",
        "100.64.0.1",
        "100.127.255.254:8451",
        "[::ffff:100.100.1.1]",
        "gateway.local",
        "GATEWAY.LOCAL.:8451",
        "test.local",
    ];

    /// DID domains a hosted mediator may reach.
    const PUBLIC_DID_DOMAINS: &[&str] = &[
        "gateway.example.com",
        "gateway.example.com:8443",
        "localhost.example.com",
        "local.example.com",
        "notlocalhost",
        "notlocal",
        "8.8.8.8",
        "172.32.0.1",
        "100.63.255.255",
        "100.128.0.1",
        "[2001:db8::1]",
        "",
        "   ",
    ];

    #[test]
    fn a_did_domain_on_this_machine_is_loopback_and_local() {
        for domain in LOOPBACK_DID_DOMAINS {
            assert!(is_loopback_did_domain(domain), "{domain} is loopback");
            assert!(is_local_did_domain(domain), "{domain} is local");
        }
    }

    #[test]
    fn a_did_domain_on_a_private_network_is_local_but_not_loopback() {
        for domain in PRIVATE_DID_DOMAINS {
            assert!(is_local_did_domain(domain), "{domain} is local");
            assert!(!is_loopback_did_domain(domain), "{domain} is not loopback");
        }
    }

    #[test]
    fn a_public_did_domain_is_neither_local_nor_loopback() {
        for domain in PUBLIC_DID_DOMAINS {
            assert!(!is_local_did_domain(domain), "{domain:?} is not local");
            assert!(!is_loopback_did_domain(domain), "{domain:?} is not loopback");
        }
    }

    #[test]
    fn a_url_is_local_by_its_host() {
        assert!(is_local_url("http://localhost:7037"));
        assert!(is_local_url("https://127.0.0.1:7037/mediator/v1"));
        assert!(is_local_url("http://[::1]:7037"));
        assert!(is_local_url("https://192.168.0.10"));
        assert!(!is_local_url("https://mediator.example.com"));
        assert!(!is_local_url("https://mediator.example/mediator/v1"));
        assert!(!is_local_url("not a url"));
        assert!(!is_local_url("localhost:7037"));
    }

    #[test]
    fn a_local_address_url_names_a_local_ip_address_or_localhost_and_no_other_name() {
        for url in [
            "http://localhost:9/v3/directline",
            "http://LOCALHOST.:9",
            "http://127.0.0.1:9",
            "http://0.0.0.0:9",
            "http://[::1]:9",
            "http://10.1.2.3",
            "http://192.168.0.10",
            "http://169.254.1.1",
            "http://[fd00::1]",
        ] {
            assert!(is_local_address_url(url), "{url}");
        }
        for url in [
            "http://stand-in.localhost:9",
            "http://directline-mock:8080",
            "http://localhost.example",
            "https://example.com",
            "http://203.0.113.7",
            "http://100.64.0.1",
            "not a url",
            "localhost:9",
        ] {
            assert!(!is_local_address_url(url), "{url}");
        }
    }

    /// The shared address space and mDNS names count only for a DID domain: a
    /// mediator endpoint there is not local. Strict egress refuses the shared
    /// address space as non-public, and still allows an mDNS name.
    #[test]
    fn a_shared_address_or_mdns_url_is_not_a_local_url() {
        assert!(!is_local_url("http://100.64.0.1:7037"));
        assert!(!is_local_url("http://mediator.local:7037"));
        assert!(validate_webhook_url("https://100.64.0.1/hook").is_err());
        assert!(validate_webhook_url("https://mediator.local/hook").is_ok());
    }
}
