//! M6: router. Deterministic and explainable; the owner's values decide, and are editable.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Values {
    pub local_only: bool,
    pub allow_cloud: bool,
    pub sensitive_kinds: Vec<String>,
}

impl Default for Values {
    fn default() -> Self {
        Self {
            local_only: false,
            allow_cloud: true,
            sensitive_kinds: ["statement", "health", "identity", "ledger", "chat"]
                .map(String::from)
                .to_vec(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    Local(&'static str),
    Cloud,
}

impl Route {
    pub fn why(&self) -> &'static str {
        match self {
            Route::Local(r) => r,
            Route::Cloud => "low sensitivity, egress grant present, cloud allowed by your values",
        }
    }
}

pub fn route(v: &Values, sensitive: bool, has_grant: bool, cloud_models: usize) -> Route {
    if v.local_only {
        Route::Local("local-only mode is on")
    } else if sensitive {
        Route::Local("sensitive data involved, so it stays on this device")
    } else if !v.allow_cloud {
        Route::Local("your values do not allow cloud")
    } else if cloud_models == 0 {
        Route::Local("no cloud model configured")
    } else if !has_grant {
        Route::Local("no egress grant, so nothing may leave")
    } else {
        Route::Cloud
    }
}
