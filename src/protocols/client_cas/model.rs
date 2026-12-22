use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientCA {
    pub distinguished_name: String,
    pub organization: Option<String>,
    pub common_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientCAsResult {
    pub cas: Vec<ClientCA>,
    pub requires_client_auth: bool,
    #[serde(default)]
    pub inconclusive: bool,
}

impl ClientCAsResult {
    /// Whether the server asks for a client certificate: `None` when no probe
    /// completed, which must not read as "not required".
    pub fn client_auth_required(&self) -> Option<bool> {
        if self.requires_client_auth {
            Some(true)
        } else if self.inconclusive {
            None
        } else {
            Some(false)
        }
    }
}
