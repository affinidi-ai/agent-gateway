//! The receiver an agent presentation names in its proof's `domain`.

/// Every label starts with this prefix. A label names no receiver, so a
/// presentation whose `domain` starts with it is never accepted as one sent
/// to a receiver.
pub const VP_DOMAIN_LABEL_PREFIX: &str = "urn:agent-gateway:label:";

/// What a presentation that is sent to no verifying receiver was signed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpLabel {
    /// An answer to a caller at an Access Point.
    Answer,
    /// A request handed to one of this gateway's own MCP Proxies.
    Proxy,
}

impl VpLabel {
    fn as_str(self) -> &'static str {
        match self {
            Self::Answer => "answer",
            Self::Proxy => "proxy",
        }
    }
}

/// The `domain` of a presentation's proof: a DID or a label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpDomain(String);

impl VpDomain {
    /// A receiver known by its DID, without any `#fragment`; `None` unless it
    /// is a `did:<method>:<id>`.
    pub fn did(did: &str) -> Option<Self> {
        let base = did
            .split_once('#')
            .map_or(did, |(base, _)| base);
        base.strip_prefix("did:")
            .and_then(|rest| rest.split_once(':'))
            .is_some_and(|(method, id)| !method.is_empty() && !id.is_empty())
            .then(|| Self(base.to_string()))
    }

    pub fn label(label: VpLabel) -> Self {
        Self(format!("{VP_DOMAIN_LABEL_PREFIX}{}", label.as_str()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_did_receiver_is_the_did_without_its_fragment() {
        for (did, domain) in [
            ("did:peer:2.Vz6Mk", Some("did:peer:2.Vz6Mk")),
            ("did:web:gw.example#key-1", Some("did:web:gw.example")),
            ("", None),
            ("#key-1", None),
            ("did:", None),
            ("did:#key-1", None),
            ("did:web:", None),
            ("did::id", None),
            ("gw.example", None),
            ("https://gw.example", None),
        ] {
            assert_eq!(
                VpDomain::did(did)
                    .as_ref()
                    .map(VpDomain::as_str),
                domain,
                "{did:?}"
            );
        }
    }

    #[test]
    fn every_label_is_under_the_reserved_prefix() {
        for (label, domain) in [
            (VpLabel::Answer, "urn:agent-gateway:label:answer"),
            (VpLabel::Proxy, "urn:agent-gateway:label:proxy"),
        ] {
            let value = VpDomain::label(label);
            assert_eq!(value.as_str(), domain);
            assert!(
                value
                    .as_str()
                    .starts_with(VP_DOMAIN_LABEL_PREFIX)
            );
        }
    }
}
