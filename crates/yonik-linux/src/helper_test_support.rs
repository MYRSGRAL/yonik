//! Только feature test-support: управляемый fake helper `Network1` на частной
//! шине для приёмки desktop-цикла без production TUN и root.
//!
//! Модель kill switch повторяет helper при `kill_switch=true`, который GUI
//! запрашивает всегда: Prepare ставит правила сессии (`VerifiedRules`), Stop
//! останавливает сессию и оставляет публичную блокировку (`RecoveryRequired`),
//! снимает её только Unlock.
use crate::system_client::State;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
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

fn failure(error: &str) -> WireError {
    WireError::Error(format!(r#"{{"version":1,"error":"{error}"}}"#))
}

fn reply(state: Reply) -> Result<String, WireError> {
    match state {
        Some(state) => Ok(format!(r#"{{"version":1,"state":"{}"}}"#, wire(state))),
        None => Err(failure("unavailable")),
    }
}

/// Общее состояние fake helper и наблюдаемый порядок вызовов.
#[derive(Default)]
struct Shared {
    state: Reply,
    calls: Vec<&'static str>,
    /// Коды ошибок следующих вызовов Unlock, по одному на вызов.
    unlock_failures: Vec<&'static str>,
    /// Задержка ответа следующего Prepare: подключение «в полёте».
    prepare_delay: Option<Duration>,
    /// Коды ошибок следующих вызовов State, по одному на вызов.
    state_failures: Vec<&'static str>,
    /// Задержка ответа следующего State: State запуска «в полёте».
    state_delay: Option<Duration>,
    /// Задержка ответа следующего Stop: остановка «в полёте».
    stop_delay: Option<Duration>,
    /// Коды ошибок следующих вызовов Stop, по одному на вызов.
    stop_failures: Vec<&'static str>,
}

struct Helper {
    shared: Arc<Mutex<Shared>>,
}
impl Helper {
    /// Записывает вызов и меняет состояние под одной блокировкой.
    fn with<T>(&self, method: &'static str, change: impl FnOnce(&mut Shared) -> T) -> T {
        let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        shared.calls.push(method);
        change(&mut shared)
    }
}
#[zbus::interface(name = "cloud.highpriority.yonik.Network1")]
impl Helper {
    async fn capabilities(&self, _request: &str) -> String {
        self.with("Capabilities", |_| ());
        r#"{"version":1,"public_protection":true,"system_tun":true,"allow_lan":false}"#.into()
    }
    async fn prepare(&self, _request: &str) -> String {
        // Правила сессии и блокировка ставятся до ответа: отмена клиента во
        // время задержки оставляет их до Stop/Unlock, как у helper.
        let delay = self.with("Prepare", |shared| {
            shared.state = Some(State::VerifiedRules);
            shared.prepare_delay.take()
        });
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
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
        self.with("Apply", |shared| shared.state = Some(State::TunnelStarting));
        reply(Some(State::TunnelStarting))
    }
    async fn state(&self, _request: &str) -> Result<String, WireError> {
        let delay = self.with("State", |shared| shared.state_delay.take());
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        // Ответ отражает состояние на момент ответа, а не вызова.
        let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        if shared.state_failures.is_empty() {
            reply(shared.state)
        } else {
            Err(failure(shared.state_failures.remove(0)))
        }
    }
    async fn stop(&self, _request: &str) -> Result<String, WireError> {
        // Без сессии и блокировки Stop ничего не оставляет; иначе kill switch
        // сохраняет публичную блокировку до Unlock. Неудачный Stop сессию не
        // меняет.
        let (state, delay) = self.with("Stop", |shared| {
            if !shared.stop_failures.is_empty() {
                return (
                    Err(shared.stop_failures.remove(0)),
                    shared.stop_delay.take(),
                );
            }
            let state = match shared.state {
                Some(State::NoManagedPolicy) => State::NoManagedPolicy,
                _ => State::RecoveryRequired,
            };
            shared.state = Some(state);
            (Ok(state), shared.stop_delay.take())
        });
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        match state {
            Ok(state) => reply(Some(state)),
            Err(error) => Err(failure(error)),
        }
    }
    async fn unlock(&self, _request: &str) -> Result<String, WireError> {
        let failed = self.with("Unlock", |shared| {
            if shared.unlock_failures.is_empty() {
                shared.state = Some(State::NoManagedPolicy);
                None
            } else {
                Some(shared.unlock_failures.remove(0))
            }
        });
        match failed {
            Some(error) => Err(failure(error)),
            None => reply(Some(State::NoManagedPolicy)),
        }
    }
}

/// Владеет именем `Network1` на переданной шине до Drop последней копии.
#[derive(Clone)]
pub struct FakeHelper {
    connection: Connection,
    shared: Arc<Mutex<Shared>>,
}
impl FakeHelper {
    pub async fn new(address: &str) -> zbus::Result<Self> {
        let shared = Arc::new(Mutex::new(Shared {
            state: Some(State::NoManagedPolicy),
            ..Shared::default()
        }));
        let connection = zbus::connection::Builder::address(address)?
            .name(SERVICE_NAME)?
            .serve_at(
                SERVICE_PATH,
                Helper {
                    shared: shared.clone(),
                },
            )?
            .build()
            .await?;
        Ok(Self { connection, shared })
    }
    /// Освобождает имя `Network1`: после ответа шины сервис на ней неизвестен,
    /// как без установленного helper.
    pub async fn release(&self) -> zbus::Result<()> {
        self.connection.release_name(SERVICE_NAME).await.map(drop)
    }
    fn shared(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Следующие ответы `State`; `None` — ошибка RPC `unavailable`.
    pub fn set_state(&self, state: Option<State>) {
        self.shared().state = state;
    }
    /// Следующий Unlock отвечает ошибкой helper с этим кодом (`unavailable`,
    /// `authorization`, `busy`…); блокировка при этом остаётся.
    pub fn fail_next_unlock(&self, error: &'static str) {
        self.shared().unlock_failures.push(error);
    }
    /// Следующий Prepare отвечает только через `delay`: подключение остаётся
    /// в полёте, и его можно отменить действием пользователя.
    pub fn delay_next_prepare(&self, delay: Duration) {
        self.shared().prepare_delay = Some(delay);
    }
    /// Следующий State отвечает ошибкой helper с этим кодом (`busy`,
    /// `timeout`…); состояние не меняется.
    pub fn fail_next_state(&self, error: &'static str) {
        self.shared().state_failures.push(error);
    }
    /// Следующий State отвечает только через `delay`.
    pub fn delay_next_state(&self, delay: Duration) {
        self.shared().state_delay = Some(delay);
    }
    /// Следующий Stop отвечает ошибкой helper с этим кодом; сессия остаётся.
    pub fn fail_next_stop(&self, error: &'static str) {
        self.shared().stop_failures.push(error);
    }
    /// Следующий Stop отвечает только через `delay`: остановка в полёте.
    pub fn delay_next_stop(&self, delay: Duration) {
        self.shared().stop_delay = Some(delay);
    }
    /// Имена методов в порядке вызова: `Capabilities`, `Prepare`, `Apply`,
    /// `State`, `Stop`, `Unlock`.
    pub fn calls(&self) -> Vec<&'static str> {
        self.shared().calls.clone()
    }
}
