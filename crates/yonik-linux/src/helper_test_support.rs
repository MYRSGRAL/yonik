//! Только feature test-support: управляемый fake helper `Network1` на частной
//! шине для приёмки desktop-цикла без production TUN и root.
use crate::system_client::State;
use std::sync::{Arc, Mutex, PoisonError};
use zbus::Connection;

const SERVICE_NAME: &str = "cloud.highpriority.yonik.Network1";
const SERVICE_PATH: &str = "/cloud/highpriority/yonik/Network";

/// Ответ `State`: состояние helper или ошибка RPC (`unavailable`).
type Reply = Option<State>;

#[derive(zbus::DBusError, Debug)]
#[zbus(prefix = "cloud.highpriority.yonik.Network1")]
enum WireError {
    Error(String),
}

fn wire(state: State) -> &'static str {
    match state {
        State::NoManagedPolicy => "no_managed_policy",
        State::TunnelStarting => "tunnel_starting",
        State::VerifiedRules => "verified_rules",
        State::RecoveryRequired => "recovery_required",
        State::Unknown => "unknown",
    }
}

fn reply(state: Reply) -> Result<String, WireError> {
    match state {
        Some(state) => Ok(format!(r#"{{"version":1,"state":"{}"}}"#, wire(state))),
        None => Err(WireError::Error(
            r#"{"version":1,"error":"unavailable"}"#.into(),
        )),
    }
}

struct Helper {
    state: Arc<Mutex<Reply>>,
}
impl Helper {
    fn replace(&self, state: State) -> Result<String, WireError> {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = Some(state);
        reply(Some(state))
    }
}
#[zbus::interface(name = "cloud.highpriority.yonik.Network1")]
impl Helper {
    async fn capabilities(&self, _request: &str) -> String {
        r#"{"version":1,"public_protection":true,"system_tun":true,"allow_lan":false}"#.into()
    }
    async fn prepare(&self, _request: &str) -> String {
        serde_json::json!({"version": 1, "handle": vec![42; 32]}).to_string()
    }
    #[zbus(name = "ApplyOutputV1")]
    async fn apply_output(
        &self,
        _request: &str,
        output: Vec<zbus::zvariant::OwnedFd>,
    ) -> Result<String, WireError> {
        // Каналы вывода worker не нужны: закрываем их сразу.
        drop(output);
        self.replace(State::TunnelStarting)
    }
    async fn state(&self, _request: &str) -> Result<String, WireError> {
        reply(*self.state.lock().unwrap_or_else(PoisonError::into_inner))
    }
    async fn stop(&self, _request: &str) -> Result<String, WireError> {
        self.replace(State::NoManagedPolicy)
    }
    async fn unlock(&self, _request: &str) -> Result<String, WireError> {
        self.replace(State::NoManagedPolicy)
    }
}

/// Владеет именем `Network1` на переданной шине до Drop последней копии.
#[derive(Clone)]
pub struct FakeHelper {
    _connection: Connection,
    state: Arc<Mutex<Reply>>,
}
impl FakeHelper {
    pub async fn new(address: &str) -> zbus::Result<Self> {
        let state = Arc::new(Mutex::new(Some(State::NoManagedPolicy)));
        let connection = zbus::connection::Builder::address(address)?
            .name(SERVICE_NAME)?
            .serve_at(
                SERVICE_PATH,
                Helper {
                    state: state.clone(),
                },
            )?
            .build()
            .await?;
        Ok(Self {
            _connection: connection,
            state,
        })
    }
    /// Следующие ответы `State`; `None` — ошибка RPC `unavailable`.
    pub fn set_state(&self, state: Option<State>) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = state;
    }
}
