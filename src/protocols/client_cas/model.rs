use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientCA {
    pub distinguished_name: String,
    pub organization: Option<String>,
    pub common_name: Option<String>,
}

/// How the server treats a client that sends no certificate, in
/// testssl.sh's terms (`clientAuth`: none, optional, required).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientAuthMode {
    /// The server sends no CertificateRequest.
    None,
    /// The server asks for a certificate but completes the handshake
    /// without one.
    Optional,
    /// The server asks for a certificate and refuses the handshake with a
    /// fatal alert when the client sends none.
    Required,
}

impl ClientAuthMode {
    pub fn label(self) -> &'static str {
        match self {
            ClientAuthMode::None => "none",
            ClientAuthMode::Optional => "optional",
            ClientAuthMode::Required => "required",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientCAsResult {
    pub cas: Vec<ClientCA>,
    /// The server sent a CertificateRequest (it asks for a client
    /// certificate, whether or not it insists on one; see `client_auth`).
    pub requires_client_auth: bool,
    #[serde(default)]
    pub inconclusive: bool,
    /// Whether a handshake without a client certificate is refused; `None`
    /// when no probe completed, or when the server asked for a certificate
    /// but the probe could not tell whether it insists on one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_auth: Option<ClientAuthMode>,
}

impl ClientCAsResult {
    /// Whether the server asks for a client certificate: `None` when no probe
    /// completed, which must not read as "not requested".
    pub fn client_auth_required(&self) -> Option<bool> {
        if self.requires_client_auth {
            Some(true)
        } else if self.inconclusive {
            None
        } else {
            Some(false)
        }
    }

    /// The server refuses clients without a certificate.
    pub fn client_certificate_required(&self) -> bool {
        self.client_auth == Some(ClientAuthMode::Required)
    }

    /// How the server answers a client without a certificate, as backends
    /// are compared: `client certificate required`, `client certificate
    /// requested (optional)`, `client certificate requested` (mode unknown)
    /// or `no client certificate request`.
    pub fn request_label(&self) -> &'static str {
        match (self.requires_client_auth, self.client_auth) {
            (_, Some(ClientAuthMode::Required)) => "client certificate required",
            (_, Some(ClientAuthMode::Optional)) => "client certificate requested (optional)",
            (true, _) => "client certificate requested",
            (false, _) => "no client certificate request",
        }
    }

    /// One-line description: `required`, `optional`, `none`, `requested
    /// (whether required is unknown)` or `inconclusive`.
    pub fn client_auth_label(&self) -> &'static str {
        match (self.client_auth, self.client_auth_required()) {
            (Some(mode), _) => mode.label(),
            (None, Some(true)) => "requested (whether required is unknown)",
            (None, Some(false)) => "none",
            (None, None) => "inconclusive",
        }
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;

    fn result(
        requested: bool,
        inconclusive: bool,
        mode: Option<ClientAuthMode>,
    ) -> ClientCAsResult {
        ClientCAsResult {
            cas: Vec::new(),
            requires_client_auth: requested,
            inconclusive,
            client_auth: mode,
        }
    }

    #[test]
    fn labels_follow_the_request_and_its_mode() {
        let required = result(true, false, Some(ClientAuthMode::Required));
        assert_eq!(required.request_label(), "client certificate required");
        assert_eq!(required.client_auth_label(), "required");
        let optional = result(true, false, Some(ClientAuthMode::Optional));
        assert_eq!(
            optional.request_label(),
            "client certificate requested (optional)"
        );
        let unknown = result(true, false, None);
        assert_eq!(unknown.request_label(), "client certificate requested");
        assert_eq!(
            unknown.client_auth_label(),
            "requested (whether required is unknown)"
        );
        let none = result(false, false, Some(ClientAuthMode::None));
        assert_eq!(none.request_label(), "no client certificate request");
        assert_eq!(none.client_auth_label(), "none");
        // Results stored before the mode was recorded.
        assert_eq!(result(false, false, None).client_auth_label(), "none");
        assert_eq!(
            result(false, true, None).client_auth_label(),
            "inconclusive"
        );
    }

    #[test]
    fn mode_serializes_in_lowercase_and_is_omitted_when_unknown() {
        let json = serde_json::to_value(result(true, false, Some(ClientAuthMode::Required)))
            .expect("serializes");
        assert_eq!(json["client_auth"], "required");
        let json = serde_json::to_value(result(true, false, None)).expect("serializes");
        assert!(json.get("client_auth").is_none());
        let stored: ClientCAsResult =
            serde_json::from_str(r#"{"cas":[],"requires_client_auth":true}"#).expect("parses");
        assert_eq!(stored.client_auth, None);
    }
}
