//! Клиент закрытого IPC v1. Потеря имени необратимо инвалидирует экземпляр.
//!
//! Helper запускается только D-Bus-активацией (у unit нет `[Install]`): клиент
//! перед закреплением владельца вызывает `StartServiceByName`. Все RPC идут на
//! закреплённый unique name и новый экземпляр не активируют; сигнал захвата имени
//! тем же владельцем (`"" -> pinned`) потерей не считается.
//!
//! Отмена или deadline после отправки мутации означает неизвестный исход эффекта.
//! При неизвестном исходе controller должен явно запросить State.
//! Prepare с политикой Fake DNS повторяется только после подтверждённого отказа.
use crate::Cancellation;
use futures_util::StreamExt;
use serde::Deserialize;
use std::{fmt, net::SocketAddr, time::Duration};
use tokio::{sync::watch, time::Instant};
use zbus::{Connection, MatchRule, MessageStream, message::Type};
const SERVICE_NAME: &str = "cloud.highpriority.yonik.Network1";
const SERVICE_PATH: &str = "/cloud/highpriority/yonik/Network";
const SERVICE_INTERFACE: &str = SERVICE_NAME;

const MAX_JSON: usize = 64 * 1024;
/// Ответы `StartServiceByName` из спецификации D-Bus.
const DBUS_START_REPLY_SUCCESS: u32 = 1;
const DBUS_START_REPLY_ALREADY_RUNNING: u32 = 2;

pub use crate::helper::{LocalExclusions, UnsupportedReason};

struct FakeDnsProfile<'a> {
    domains: &'a [String],
    policy: Option<&'a yonik_engine::policy_wire::SystemPolicy>,
    policy_resolver: Option<SocketAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientError {
    InvalidRequest,
    /// `None` — причина не передана или незнакома этому клиенту.
    Unsupported(Option<UnsupportedReason>),
    Busy,
    Denied,
    InvalidHandle,
    Stale,
    Timeout,
    Cancelled,
    /// Helper есть, но не ответил: отказ активации установленного сервиса
    /// (unit упал, `start-limit-hit`), ошибка шины или ответ `unavailable`.
    /// Блокировка kill switch при этом могла остаться.
    Unavailable,
    /// Сервиса helper нет: системной шины нет, либо имя на ней не
    /// зарегистрировано и не активируемо (`ServiceUnknown`). Helper не
    /// установлен и сеть не менял.
    NotInstalled,
    Deadline,
    OwnerLost,
    Protocol,
    /// Helper отверг необязательное поле, которое этот клиент отправляет:
    /// работает helper старше клиента, обычно не перезапущенный после
    /// обновления пакета (ADR-017, O-16). Как и `InvalidRequest`, ничего не
    /// меняет на хосте.
    Outdated,
}
impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ClientError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    NoManagedPolicy,
    TunnelStarting,
    VerifiedRules,
    RecoveryRequired,
    Unknown,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    version: u32,
    pub public_protection: bool,
    pub system_tun: bool,
    pub allow_lan: bool,
}

/// Разрешает лишь попытку Prepare с attribution; не доказывает активную сессию.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativePrepareEligibility {
    version: u32,
    pub can_prepare_attribution: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleCapabilities {
    version: u32,
    pub canonical_fd_transport: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BundlePreparedReply {
    version: u32,
    handle: [u8; 32],
    intent_digest: [u8; 32],
    runtime_config_digest: [u8; 32],
    runtime_bundle_digest: [u8; 32],
}
pub struct PreparedBundle {
    prepared: Prepared,
    pub intent_digest: [u8; 32],
    pub runtime_config_digest: [u8; 32],
    pub runtime_bundle_digest: [u8; 32],
}
/// Одноразовый непрозрачный handle привязан к экземпляру клиента; Debug скрыт.
pub struct Prepared {
    handle: [u8; 32],
    owner: String,
    peer: String,
}
impl fmt::Debug for Prepared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Prepared(<скрыто>)")
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreparedReply {
    version: u32,
    handle: [u8; 32],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateReply {
    version: u32,
    state: State,
}
/// Без `deny_unknown_fields` (ADR-017): новое поле в ответе об ошибке от более
/// свежего helper не должно превращать известный отказ в ошибку протокола.
#[derive(Deserialize)]
struct ErrorReply {
    version: u32,
    error: String,
    /// Helper без поля `reason` остаётся совместимым.
    #[serde(default)]
    reason: Option<String>,
}
fn decode<T: serde::de::DeserializeOwned>(json: &str) -> Result<T, ClientError> {
    if json.len() > MAX_JSON || !json.trim_start().starts_with('{') {
        return Err(ClientError::Protocol);
    }
    serde_json::from_str(json).map_err(|_| ClientError::Protocol)
}
fn version(version: u32) -> Result<(), ClientError> {
    if version == 1 {
        Ok(())
    } else {
        Err(ClientError::Protocol)
    }
}
fn remote(_error: zbus::Error) -> ClientError {
    ClientError::Unavailable
}
/// Ответ `StartServiceByName`: имя не активируемо. Прочие ошибки активации
/// (`Spawn.*`, отказ systemd unit) означают установленный, но упавший helper.
fn activation_error(error: zbus::Error) -> ClientError {
    const SERVICE_UNKNOWN: &str = "org.freedesktop.DBus.Error.ServiceUnknown";
    match &error {
        zbus::Error::MethodError(name, _, _) if name.as_str() == SERVICE_UNKNOWN => {
            ClientError::NotInstalled
        }
        zbus::Error::FDO(error) if matches!(**error, zbus::fdo::Error::ServiceUnknown(_)) => {
            ClientError::NotInstalled
        }
        _ => remote(error),
    }
}
/// `NameOwnerChanged` о захвате имени уже закреплённым владельцем.
fn is_pinned_acquisition(message: &zbus::Message, pinned: &str) -> bool {
    message
        .body()
        .deserialize::<(&str, &str, &str)>()
        .is_ok_and(|(name, _, new)| name == SERVICE_NAME && new == pinned)
}
fn helper_error(json: &str) -> ClientError {
    let Ok(reply) = decode::<ErrorReply>(json) else {
        return ClientError::Protocol;
    };
    if version(reply.version).is_err() {
        return ClientError::Protocol;
    }
    match reply.error.as_str() {
        "invalid_request" => ClientError::InvalidRequest,
        "unsupported" => ClientError::Unsupported(
            reply
                .reason
                .as_deref()
                .and_then(UnsupportedReason::from_wire),
        ),
        "busy" => ClientError::Busy,
        "authorization" => ClientError::Denied,
        "invalid_handle" => ClientError::InvalidHandle,
        "stale" => ClientError::Stale,
        "timeout" => ClientError::Timeout,
        "cancelled" => ClientError::Cancelled,
        "unavailable" => ClientError::Unavailable,
        _ => ClientError::Protocol,
    }
}

pub struct SystemClient {
    connection: Connection,
    owner: String,
    lost: watch::Receiver<bool>,
    monitor: tokio::task::JoinHandle<()>,
}
impl Drop for SystemClient {
    fn drop(&mut self) {
        self.monitor.abort();
    }
}
impl SystemClient {
    /// Production использует только system bus, без session fallback.
    pub async fn system(deadline: Instant, mut cancel: Cancellation) -> Result<Self, ClientError> {
        let setup_cancel = cancel.clone();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ClientError::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(ClientError::Deadline),
            result = async {
                // Без системной шины нет и D-Bus-активируемого helper.
                let connection = Connection::system()
                    .await
                    .map_err(|_| ClientError::NotInstalled)?;
                Self::on_connection(connection, deadline, setup_cancel).await
            } => result,
        }
    }
    /// Явная шина для embedding и private-bus acceptance; destination фиксирован.
    pub async fn on_connection(
        connection: Connection,
        deadline: Instant,
        mut cancel: Cancellation,
    ) -> Result<Self, ClientError> {
        let setup = async {
            // Ошибка активации не фатальна: решает GetNameOwner (helper мог быть
            // запущен без service-файла). Её причину сохраняем, если имени нет.
            let activation = Self::activate(&connection).await;
            let rule = MatchRule::builder()
                .msg_type(Type::Signal)
                .sender("org.freedesktop.DBus")
                .map_err(remote)?
                .interface("org.freedesktop.DBus")
                .map_err(remote)?
                .member("NameOwnerChanged")
                .map_err(remote)?
                .path("/org/freedesktop/DBus")
                .map_err(remote)?
                .add_arg(SERVICE_NAME)
                .map_err(remote)?
                .build();
            let mut changes = MessageStream::for_match_rule(rule, &connection, Some(16))
                .await
                .map_err(remote)?;
            let owner = match Self::owner(&connection).await {
                Ok(owner) => owner,
                Err(error) => return Err(activation.err().unwrap_or(error)),
            };
            let (tx, lost) = watch::channel(false);
            let pinned = owner.clone();
            let monitor = tokio::spawn(async move {
                // Активация публикует ("" -> owner), и сигнал может уже стоять в
                // очереди. Unique names не переиспользуются, поэтому new == pinned
                // означает только этот захват. Любая иная смена owner, ошибка
                // разбора, переполнение или конец потока закрывают fence.
                while let Some(Ok(message)) = changes.next().await {
                    if !is_pinned_acquisition(&message, &pinned) {
                        break;
                    }
                }
                let _ = tx.send(true);
            });
            Ok(Self {
                connection,
                owner,
                lost,
                monitor,
            })
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ClientError::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(ClientError::Deadline),
            result = setup => result,
        }
    }
    /// Явная активация по `.service`; владельца не закрепляет — это делает GetNameOwner.
    async fn activate(connection: &Connection) -> Result<(), ClientError> {
        let reply = connection
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "StartServiceByName",
                &(SERVICE_NAME, 0u32),
            )
            .await
            .map_err(activation_error)?;
        match reply
            .body()
            .deserialize::<u32>()
            .map_err(|_| ClientError::Protocol)?
        {
            DBUS_START_REPLY_SUCCESS | DBUS_START_REPLY_ALREADY_RUNNING => Ok(()),
            _ => Err(ClientError::Protocol),
        }
    }
    async fn owner(connection: &Connection) -> Result<String, ClientError> {
        let reply = connection
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "GetNameOwner",
                &(SERVICE_NAME,),
            )
            .await
            .map_err(remote)?;
        let owner: String = reply
            .body()
            .deserialize()
            .map_err(|_| ClientError::Protocol)?;
        if !owner.starts_with(':') {
            return Err(ClientError::Protocol);
        }
        Ok(owner)
    }
    async fn call(
        &mut self,
        method: &str,
        request: String,
        deadline: Instant,
        mut cancel: Cancellation,
    ) -> Result<String, ClientError> {
        if *self.lost.borrow() || self.lost.has_changed().is_err() {
            return Err(ClientError::OwnerLost);
        }
        if request.len() > MAX_JSON {
            return Err(ClientError::InvalidRequest);
        }
        let operation = async {
            let (reply, failed) = match self
                .connection
                .call_method(
                    Some(self.owner.as_str()),
                    SERVICE_PATH,
                    Some(SERVICE_INTERFACE),
                    method,
                    &(request,),
                )
                .await
            {
                Ok(reply) => (reply, false),
                Err(zbus::Error::MethodError(_, _, reply)) => (reply, true),
                Err(error) => return Err(remote(error)),
            };
            if reply.header().sender().map(|s| s.as_str()) != Some(self.owner.as_str())
                || reply.body().len() > MAX_JSON + 8
                || matches!(
                    method,
                    "BundleCapabilitiesV1" | "NativePrepareEligibilityV1"
                ) && (reply.header().unix_fds().unwrap_or(0) != 0
                    || reply.body().signature().as_ref().map(|s| s.as_str()) != Some("s"))
            {
                return Err(ClientError::Protocol);
            }
            if failed
                && method == "NativePrepareEligibilityV1"
                && reply.header().error_name().map(|name| name.as_str())
                    == Some("org.freedesktop.DBus.Error.UnknownMethod")
            {
                if Self::owner(&self.connection).await? != self.owner {
                    return Err(ClientError::OwnerLost);
                }
                return Ok("{\"version\":1,\"can_prepare_attribution\":false}".into());
            }
            let json: String = reply
                .body()
                .deserialize()
                .map_err(|_| ClientError::Protocol)?;
            if json.len() > MAX_JSON {
                return Err(ClientError::Protocol);
            }
            if Self::owner(&self.connection).await? != self.owner {
                return Err(ClientError::OwnerLost);
            }
            if failed {
                if reply.header().error_name().map(|name| name.as_str())
                    != Some("cloud.highpriority.yonik.Network1.Error")
                {
                    return Err(ClientError::Protocol);
                }
                return Err(helper_error(&json));
            }
            Ok(json)
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ClientError::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(ClientError::Deadline),
            _ = self.lost.changed() => Err(ClientError::OwnerLost),
            result = operation => result,
        }
    }
    async fn call_with_resources(
        &mut self,
        method: &str,
        request: String,
        resources: &[std::fs::File],
        deadline: Instant,
        mut cancel: Cancellation,
    ) -> Result<String, ClientError> {
        if *self.lost.borrow() || self.lost.has_changed().is_err() {
            return Err(ClientError::OwnerLost);
        }
        if request.len() > MAX_JSON {
            return Err(ClientError::InvalidRequest);
        }
        use std::os::fd::AsFd;
        if resources.is_empty() || resources.len() > 16 {
            return Err(ClientError::InvalidRequest);
        }
        let fds: Vec<zbus::zvariant::Fd<'_>> =
            resources.iter().map(|file| file.as_fd().into()).collect();
        let operation = async {
            let (reply, failed) = match self
                .connection
                .call_method(
                    Some(self.owner.as_str()),
                    SERVICE_PATH,
                    Some(SERVICE_INTERFACE),
                    method,
                    &(request, fds),
                )
                .await
            {
                Ok(reply) => (reply, false),
                Err(zbus::Error::MethodError(_, _, reply)) => (reply, true),
                Err(error) => return Err(remote(error)),
            };
            if reply.header().sender().map(|s| s.as_str()) != Some(self.owner.as_str())
                || reply.body().len() > MAX_JSON + 8
                || reply.header().unix_fds().unwrap_or(0) != 0
                || reply.body().signature().as_ref().map(|s| s.as_str()) != Some("s")
            {
                return Err(ClientError::Protocol);
            }
            let json: String = reply
                .body()
                .deserialize()
                .map_err(|_| ClientError::Protocol)?;
            if json.len() > MAX_JSON {
                return Err(ClientError::Protocol);
            }
            if Self::owner(&self.connection).await? != self.owner {
                return Err(ClientError::OwnerLost);
            }
            if failed {
                if reply.header().error_name().map(|name| name.as_str())
                    != Some("cloud.highpriority.yonik.Network1.Error")
                {
                    return Err(ClientError::Protocol);
                }
                return Err(helper_error(&json));
            }
            Ok(json)
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(ClientError::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(ClientError::Deadline),
            _ = self.lost.changed() => Err(ClientError::OwnerLost),
            result = operation => result,
        }
    }
    pub async fn native_prepare_eligibility(
        &mut self,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<NativePrepareEligibility, ClientError> {
        let json = match self
            .call(
                "NativePrepareEligibilityV1",
                "{\"version\":1}".into(),
                deadline,
                cancel,
            )
            .await
        {
            Ok(json) => json,
            Err(ClientError::Unsupported(_)) => {
                return Ok(NativePrepareEligibility {
                    version: 1,
                    can_prepare_attribution: false,
                });
            }
            Err(error) => return Err(error),
        };
        let reply: NativePrepareEligibility = decode(&json)?;
        version(reply.version)?;
        Ok(reply)
    }
    pub async fn capabilities(
        &mut self,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<Capabilities, ClientError> {
        let reply: Capabilities = decode(
            &self
                .call("Capabilities", "{\"version\":1}".into(), deadline, cancel)
                .await?,
        )?;
        version(reply.version)?;
        Ok(reply)
    }
    pub async fn prepare(
        &mut self,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<Prepared, ClientError> {
        let reply: PreparedReply = decode(
            &self
                .call(
                    "Prepare",
                    "{\"version\":1,\"mode\":\"public_protection\",\"allow_lan\":false}".into(),
                    deadline,
                    cancel,
                )
                .await?,
        )?;
        version(reply.version)?;
        Ok(Prepared {
            handle: reply.handle,
            owner: self.owner.clone(),
            peer: self
                .connection
                .unique_name()
                .ok_or(ClientError::Unavailable)?
                .to_string(),
        })
    }
    /// Только проверенное переносимое намерение; native config и пути не принимаются.
    pub async fn prepare_full_profile(
        &mut self,
        request: &crate::helper::profile_intent::FullProfileRequest,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<Prepared, ClientError> {
        let mut bytes = Vec::new();
        request
            .write_sensitive(&mut bytes)
            .map_err(|_| ClientError::InvalidRequest)?;
        let request = String::from_utf8(bytes).map_err(|_| ClientError::InvalidRequest)?;
        let reply: PreparedReply = decode(
            &self
                .call("PrepareFullProfileV1", request, deadline, cancel)
                .await?,
        )?;
        version(reply.version)?;
        Ok(Prepared {
            handle: reply.handle,
            owner: self.owner.clone(),
            peer: self
                .connection
                .unique_name()
                .ok_or(ClientError::Unavailable)?
                .to_string(),
        })
    }
    /// Только проверенное переносимое намерение; native config и пути не принимаются.
    pub async fn prepare_profile(
        &mut self,
        server: &yonik_import::ServerIntent,
        engine: yonik_engine::Engine,
        kill_switch: bool,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<Prepared, ClientError> {
        self.prepare_profile_with_dns(server, engine, kill_switch, None, deadline, cancel)
            .await
    }

    /// Стенд системного DNS использует обычный admission Prepare и ApplyOutputV1.
    #[cfg(feature = "test-support")]
    pub async fn prepare_fake_dns_profile(
        &mut self,
        server: &yonik_import::ServerIntent,
        engine: yonik_engine::Engine,
        kill_switch: bool,
        domains: &[String],
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<Prepared, ClientError> {
        self.prepare_profile_with_dns(
            server,
            engine,
            kill_switch,
            Some(FakeDnsProfile {
                domains,
                policy: None,
                policy_resolver: None,
            }),
            deadline,
            cancel,
        )
        .await
    }

    /// Системный Fake DNS для явно заданных суффиксов с проверяемой политикой.
    /// После Busy или Stale запрашивает новый Prepare в ограниченном окне.
    #[allow(clippy::too_many_arguments)] // Явные границы IPC и отмены.
    pub async fn prepare_fake_dns_policy_profile(
        &mut self,
        server: &yonik_import::ServerIntent,
        engine: yonik_engine::Engine,
        kill_switch: bool,
        domains: &[String],
        policy: &yonik_engine::policy_wire::SystemPolicy,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<Prepared, ClientError> {
        self.prepare_fake_dns_policy_profile_with_resolver(
            server,
            engine,
            kill_switch,
            domains,
            policy,
            None,
            deadline,
            cancel,
        )
        .await
    }

    /// Явный адрес DNS-over-TCP для политики. При его отсутствии сохраняется
    /// прежний wire-запрос.
    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_fake_dns_policy_profile_with_resolver(
        &mut self,
        server: &yonik_import::ServerIntent,
        engine: yonik_engine::Engine,
        kill_switch: bool,
        domains: &[String],
        policy: &yonik_engine::policy_wire::SystemPolicy,
        policy_resolver: Option<SocketAddr>,
        deadline: Instant,
        mut cancel: Cancellation,
    ) -> Result<Prepared, ClientError> {
        let retry_window = Duration::from_secs(3);
        let mut retry_until = deadline.min(Instant::now() + retry_window);
        let mut saw_stale = false;
        loop {
            let result = self
                .prepare_profile_with_dns(
                    server,
                    engine,
                    kill_switch,
                    Some(FakeDnsProfile {
                        domains,
                        policy: Some(policy),
                        policy_resolver,
                    }),
                    deadline,
                    cancel.clone(),
                )
                .await;
            let now = Instant::now();
            if matches!(result, Err(ClientError::Stale)) && !saw_stale {
                // Первая проверка могла занять несколько секунд до смены сети.
                saw_stale = true;
                retry_until = deadline.min(now + retry_window);
            }
            if !matches!(result, Err(ClientError::Busy | ClientError::Stale)) || now >= retry_until
            {
                return result;
            }
            let retry_at = retry_until.min(now + Duration::from_millis(50));
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(ClientError::Cancelled),
                () = tokio::time::sleep_until(retry_at) => {}
            }
            if Instant::now() >= retry_until {
                return result;
            }
        }
    }

    async fn prepare_profile_with_dns(
        &mut self,
        server: &yonik_import::ServerIntent,
        engine: yonik_engine::Engine,
        kill_switch: bool,
        fake_dns: Option<FakeDnsProfile<'_>>,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<Prepared, ClientError> {
        #[derive(serde::Serialize)]
        struct Request<'a> {
            version: u32,
            mode: &'static str,
            engine: &'static str,
            kill_switch: bool,
            server: &'a yonik_import::ServerIntent,
            #[serde(skip_serializing_if = "Option::is_none")]
            fake_dns_domains: Option<&'a [String]>,
            #[serde(skip_serializing_if = "Option::is_none")]
            fake_dns_policy_resolver: Option<SocketAddr>,
            #[serde(skip_serializing_if = "Option::is_none")]
            policy: Option<&'a yonik_engine::policy_wire::SystemPolicy>,
        }
        let request = serde_json::to_string(&Request {
            version: 1,
            mode: if fake_dns.is_some() {
                "system_profile_fake_dns"
            } else {
                "system_profile"
            },
            engine: match engine {
                yonik_engine::Engine::Xray => "xray",
                yonik_engine::Engine::SingBox => "sing-box",
            },
            kill_switch,
            server,
            fake_dns_domains: fake_dns.as_ref().map(|profile| profile.domains),
            fake_dns_policy_resolver: fake_dns
                .as_ref()
                .and_then(|profile| profile.policy_resolver),
            policy: fake_dns.and_then(|profile| profile.policy),
        })
        .map_err(|_| ClientError::InvalidRequest)?;
        let reply: PreparedReply = decode(&self.call("Prepare", request, deadline, cancel).await?)?;
        version(reply.version)?;
        Ok(Prepared {
            handle: reply.handle,
            owner: self.owner.clone(),
            peer: self
                .connection
                .unique_name()
                .ok_or(ClientError::Unavailable)?
                .to_string(),
        })
    }
    /// Additive Prepare с закрытой проверенной переносимой policy.
    pub async fn prepare_profile_policy(
        &mut self,
        server: &yonik_import::ServerIntent,
        engine: yonik_engine::Engine,
        kill_switch: bool,
        policy: &yonik_engine::policy_wire::SystemPolicy,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<Prepared, ClientError> {
        self.prepare_profile_policy_with_exclusions(
            server,
            engine,
            kill_switch,
            policy,
            LocalExclusions::default(),
            deadline,
            cancel,
        )
        .await
    }
    /// То же с намерением исключить LAN и подсети других VPN из захвата TUN.
    /// Поле уходит только при включённом исключении: helper без поддержки
    /// исключений получает прежний запрос.
    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_profile_policy_with_exclusions(
        &mut self,
        server: &yonik_import::ServerIntent,
        engine: yonik_engine::Engine,
        kill_switch: bool,
        policy: &yonik_engine::policy_wire::SystemPolicy,
        exclusions: LocalExclusions,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<Prepared, ClientError> {
        let request = profile_policy_request(server, engine, kill_switch, policy, exclusions)?;
        // Лимит проверяется до RPC: после него `invalid_request` приходит
        // только от helper.
        if request.len() > MAX_JSON {
            return Err(ClientError::InvalidRequest);
        }
        let reply = self
            .call("Prepare", request, deadline, cancel)
            .await
            .map_err(|error| outdated_helper(error, exclusions))?;
        let reply: PreparedReply = decode(&reply)?;
        version(reply.version)?;
        Ok(Prepared {
            handle: reply.handle,
            owner: self.owner.clone(),
            peer: self
                .connection
                .unique_name()
                .ok_or(ClientError::Unavailable)?
                .to_string(),
        })
    }
    /// Синхронная проверка fence для снимков GUI между RPC.
    pub fn owner_lost(&self) -> bool {
        *self.lost.borrow() || self.lost.has_changed().is_err()
    }
    pub async fn bundle_capabilities(
        &mut self,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<BundleCapabilities, ClientError> {
        let json = self
            .call(
                "BundleCapabilitiesV1",
                "{\"version\":1}".into(),
                deadline,
                cancel,
            )
            .await?;
        let reply: BundleCapabilities = decode(&json)?;
        version(reply.version)?;
        Ok(reply)
    }
    pub async fn prepare_bundle(
        &mut self,
        request: &crate::bundle_request::BundleRequest,
        resources: &[std::fs::File],
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<PreparedBundle, ClientError> {
        if resources.len() != request.canonical.len() {
            return Err(ClientError::InvalidRequest);
        }
        if !self
            .bundle_capabilities(deadline, cancel.clone())
            .await?
            .canonical_fd_transport
        {
            return Err(ClientError::Unsupported(None));
        }
        let intent = request.digest().map_err(|_| ClientError::InvalidRequest)?;
        let json = request.encode().map_err(|_| ClientError::InvalidRequest)?;
        let reply = self
            .call_with_resources("PrepareBundleV1", json, resources, deadline, cancel)
            .await?;
        let dto: BundlePreparedReply = decode(&reply)?;
        version(dto.version)?;
        if dto.intent_digest != intent {
            return Err(ClientError::Protocol);
        }
        Ok(PreparedBundle {
            prepared: Prepared {
                handle: dto.handle,
                owner: self.owner.clone(),
                peer: self
                    .connection
                    .unique_name()
                    .ok_or(ClientError::Unavailable)?
                    .to_string(),
            },
            intent_digest: intent,
            runtime_config_digest: dto.runtime_config_digest,
            runtime_bundle_digest: dto.runtime_bundle_digest,
        })
    }
    pub async fn apply_bundle(
        &mut self,
        prepared: PreparedBundle,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<State, ClientError> {
        self.apply(prepared.prepared, deadline, cancel).await
    }

    pub async fn apply(
        &mut self,
        prepared: Prepared,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<State, ClientError> {
        if prepared.owner != self.owner
            || Some(prepared.peer.as_str()) != self.connection.unique_name().map(|n| n.as_str())
        {
            return Err(ClientError::Stale);
        }
        let request = serde_json::json!({"version":1,"handle":prepared.handle}).to_string();
        self.state_call("Apply", request, deadline, cancel).await
    }
    async fn state_call(
        &mut self,
        method: &str,
        request: String,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<State, ClientError> {
        let reply: StateReply = decode(&self.call(method, request, deadline, cancel).await?)?;
        version(reply.version)?;
        Ok(reply.state)
    }
    pub async fn state(
        &mut self,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<State, ClientError> {
        self.state_call("State", "{\"version\":1}".into(), deadline, cancel)
            .await
    }
    pub async fn stop(
        &mut self,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<State, ClientError> {
        self.state_call("Stop", "{\"version\":1}".into(), deadline, cancel)
            .await
    }
    pub async fn unlock(
        &mut self,
        deadline: Instant,
        cancel: Cancellation,
    ) -> Result<State, ClientError> {
        self.state_call("Unlock", "{\"version\":1}".into(), deadline, cancel)
            .await
    }
}

pub mod output;

pub use output::PreparedOutput;

/// Корректный запрос этого клиента helper того же пакета не отвергает, а
/// helper до исключений (`deny_unknown_fields`) отвечает на поле
/// `exclusions` кодом `invalid_request`: это рассинхрон версий.
fn outdated_helper(error: ClientError, exclusions: LocalExclusions) -> ClientError {
    match error {
        ClientError::InvalidRequest if !exclusions.is_empty() => ClientError::Outdated,
        error => error,
    }
}

pub(crate) fn profile_policy_request(
    server: &yonik_import::ServerIntent,
    engine: yonik_engine::Engine,
    kill_switch: bool,
    policy: &yonik_engine::policy_wire::SystemPolicy,
    exclusions: LocalExclusions,
) -> Result<String, ClientError> {
    #[derive(serde::Serialize)]
    struct Request<'a> {
        version: u32,
        mode: &'static str,
        engine: &'static str,
        kill_switch: bool,
        server: &'a yonik_import::ServerIntent,
        policy: &'a yonik_engine::policy_wire::SystemPolicy,
        #[serde(skip_serializing_if = "LocalExclusions::is_empty")]
        exclusions: LocalExclusions,
    }
    serde_json::to_string(&Request {
        version: 1,
        mode: "system_profile_policy",
        engine: match engine {
            yonik_engine::Engine::Xray => "xray",
            yonik_engine::Engine::SingBox => "sing-box",
        },
        kill_switch,
        server,
        policy,
        exclusions,
    })
    .map_err(|_| ClientError::InvalidRequest)
}

#[cfg(test)]
mod error_reply_tests {
    use super::*;

    #[test]
    fn extra_error_fields_keep_the_same_classification() {
        for (plain, expected) in [
            (
                r#"{"version":1,"error":"unsupported","reason":"vpn_conflict""#,
                ClientError::Unsupported(Some(UnsupportedReason::VpnConflict)),
            ),
            (
                r#"{"version":1,"error":"unsupported""#,
                ClientError::Unsupported(None),
            ),
            (r#"{"version":1,"error":"busy""#, ClientError::Busy),
            (r#"{"version":1,"error":"future""#, ClientError::Protocol),
        ] {
            assert_eq!(helper_error(&format!("{plain}}}")), expected, "{plain}");
            let extended = format!(r#"{plain},"stage":"route_check","hint":{{"n":1}}}}"#);
            assert_eq!(helper_error(&extended), expected, "{extended}");
        }
    }

    #[test]
    fn error_reply_still_requires_version_and_code() {
        for json in [
            r#"{"error":"busy","stage":"route_check"}"#,
            r#"{"version":1,"stage":"route_check"}"#,
            r#"{"version":2,"error":"busy","stage":"route_check"}"#,
            r#"{"version":1,"error":"busy","version":1}"#,
        ] {
            assert_eq!(helper_error(json), ClientError::Protocol, "{json}");
        }
        let oversized = format!(
            r#"{{"version":1,"error":"busy","stage":"{}"}}"#,
            "x".repeat(MAX_JSON)
        );
        assert_eq!(helper_error(&oversized), ClientError::Protocol);
    }
}

#[cfg(test)]
mod tests {
    use super::{SERVICE_NAME, is_pinned_acquisition};

    fn name_owner_changed<B>(body: &B) -> zbus::Message
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
    {
        zbus::Message::signal(
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameOwnerChanged",
        )
        .unwrap()
        .build(body)
        .unwrap()
    }

    #[test]
    fn только_захват_закреплённым_владельцем_не_закрывает_fence() {
        let pinned = ":1.7";
        let acquired = name_owner_changed(&(SERVICE_NAME, "", pinned));
        assert!(is_pinned_acquisition(&acquired, pinned));
        let transferred = name_owner_changed(&(SERVICE_NAME, ":1.3", pinned));
        assert!(is_pinned_acquisition(&transferred, pinned));
        for lost in [
            name_owner_changed(&(SERVICE_NAME, pinned, "")),
            name_owner_changed(&(SERVICE_NAME, pinned, ":1.8")),
            name_owner_changed(&(SERVICE_NAME, "", ":1.8")),
            name_owner_changed(&("org.example.Other", "", pinned)),
            name_owner_changed(&(SERVICE_NAME, pinned)),
            name_owner_changed(&(1u32, 2u32, 3u32)),
        ] {
            assert!(!is_pinned_acquisition(&lost, pinned));
        }
    }
}
