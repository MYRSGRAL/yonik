//! Startup координация обычного actor. Снимки planner не заменяют admission Connect.
use super::*;
use crate::{
    startup_identity::Identity,
    startup_policy::{self as policy, ProfileKind, Target},
};

#[derive(Serialize)]
pub(super) struct View {
    pub start_hidden: bool,
    pub revision: String,
    pub autostart_into_tray: bool,
    pub autoconnect: bool,
    /// Есть ли цель: последний успешно подключённый профиль (ADR-016).
    pub has_target: bool,
    pub request_id: Option<String>,
    pub error: Option<&'static str>,
    pub save: &'static str,
    pub attempt: &'static str,
    /// Причина несостоявшегося автоподключения для главного экрана. В отличие
    /// от `error`, не заменяется ошибкой сохранения переключателей и снимается
    /// первым успешным подключением.
    pub blocked_reason: Option<&'static str>,
    pub xdg: &'static str,
    #[serde(skip)]
    pub owner: Option<Identity>,
    #[serde(skip)]
    pub custody: Option<yonik_linux::CredentialOwnerGuard>,
    #[serde(skip)]
    pub initialization_failed: bool,
    #[serde(skip)]
    pub xdg_root: Option<PathBuf>,
}
impl Default for View {
    fn default() -> Self {
        Self {
            start_hidden: false,
            revision: "0".into(),
            autostart_into_tray: false,
            autoconnect: false,
            has_target: false,
            request_id: None,
            error: None,
            save: "idle",
            attempt: "pending",
            blocked_reason: None,
            xdg: "unchanged",
            owner: None,
            custody: None,
            initialization_failed: false,
            xdg_root: None,
        }
    }
}
impl View {
    pub(super) fn block(&mut self, reason: &'static str) {
        self.attempt = "blocked";
        self.error = Some(reason);
        self.blocked_reason = Some(reason);
    }
    /// Ручное подключение заменяет несостоявшееся автоподключение: причина
    /// снимается с главного экрана и из статуса раздела «Запуск». Ошибка
    /// сохранения переключателей, заменившая причину, остаётся.
    pub(super) fn clear_blocked_reason(&mut self) {
        if let Some(reason) = self.blocked_reason.take() {
            if self.error == Some(reason) {
                self.error = None;
            }
        }
    }
    /// Запись XDG опубликована без подтверждённой надёжности: автоматические
    /// действия в этом запуске не выполняются. Главный экран сообщает о
    /// несостоявшемся автоподключении, только если оно включено.
    pub(super) fn xdg_durability_unknown(&mut self, autoconnect: bool) {
        if autoconnect {
            self.block("startup_xdg_unknown");
        } else {
            self.attempt = "off";
            self.error = Some("startup_xdg_unknown");
        }
    }
}
pub(super) fn number(value: &str) -> Option<u64> {
    value
        .parse::<u64>()
        .ok()
        .filter(|number| number.to_string() == value)
}
/// Профиль цели, найденный в repository по устойчивой идентичности. Выбор
/// применяется только после решения planner.
pub(super) enum Located {
    Server(Box<ResolvedProfile>),
    /// Полный профиль Xray на текущей странице каталога.
    FullProfile {
        source_id: i64,
        id: i64,
    },
}
impl Located {
    pub(super) fn target(&self) -> Target {
        match self {
            Self::Server(profile) => Target::new(
                profile.profile.source_id,
                profile.profile.id,
                ProfileKind::Server,
            ),
            Self::FullProfile { source_id, id } => {
                Target::new(*source_id, *id, ProfileKind::FullProfile)
            }
        }
    }
}
/// Профиль не найден: источник удалён или сервера больше нет в подписке.
/// Repository удаляет `id` вместе с сервером, поэтому цель не вернётся.
pub(super) const PROFILE_MISSING: DesktopError = DesktopError("startup_profile_missing");
const BINDING: DesktopError = DesktopError("startup_binding");
impl Actor {
    pub(super) async fn startup_select_profile(&mut self, profile: ResolvedProfile) -> Result<()> {
        self.clear_selection();
        self.state.source_id = Some(profile.profile.source_id);
        self.page().await.map_err(|_| BINDING)?;
        if self.catalog_coordinates
            != Some((
                profile.profile.source_id,
                profile.source_generation,
                profile.snapshot_generation,
                profile.snapshot_revision,
            ))
        {
            return Err(BINDING);
        }
        self.state.selected_kind = Some("server");
        self.state.selected_profile = Some(profile.profile.id);
        self.state.selected_name = Some(profile.profile.name.clone());
        self.selected = Some(profile);
        Ok(())
    }
    pub(super) fn startup_view(&mut self) {
        self.state.startup.revision = self.preferences.revision.to_string();
        self.state.startup.autostart_into_tray = self.preferences.autostart_into_tray;
        self.state.startup.autoconnect = self.preferences.autoconnect;
        self.state.startup.has_target = self.preferences.autoconnect_target.is_some();
    }
    /// Устойчивая идентичность выбранного профиля. Для полного профиля Xray —
    /// сам профиль, а не сервер-кандидат: кандидат выбирается заново при Connect.
    pub(super) fn selected_target(&self) -> Option<Target> {
        if let Some(native) = &self.selected_native {
            return self
                .state
                .selected_profile
                .map(|id| Target::new(native.source_id, id, ProfileKind::FullProfile));
        }
        self.selected.as_ref().map(|profile| {
            Target::new(
                profile.profile.source_id,
                profile.profile.id,
                ProfileKind::Server,
            )
        })
    }
    /// Цель автоподключения — последний успешно подключённый профиль
    /// (ADR-016). Записывается без действия пользователя; та же цель файл не
    /// переписывает. Привязка к repository та же, что проверяет startup.
    pub(super) fn remember_autoconnect_target(&mut self, target: Target) {
        self.state.startup.clear_blocked_reason();
        let Some(owner) = self.state.startup.owner.clone() else {
            return;
        };
        if self.state.ephemeral
            || self.state.preferences_warning
            || !target.valid()
            || (self.preferences.autoconnect_target.as_ref() == Some(&target)
                && self.preferences.repository_identity.as_ref() == Some(&owner))
            || !owner.matches(self.preferences_store.directory())
        {
            return;
        }
        let mut next = self.preferences.clone();
        next.autoconnect_target = Some(target);
        next.repository_identity = Some(owner);
        self.save_startup_target(next);
    }
    /// Профиль цели исчез из repository: цель снимается, автоподключение
    /// не выбирает другой сервер. Следующее подключение запишет новую цель.
    pub(super) fn forget_autoconnect_target(&mut self, target: &Target) {
        if self.preferences.autoconnect_target.as_ref() != Some(target) {
            return;
        }
        let mut next = self.preferences.clone();
        next.autoconnect_target = None;
        self.save_startup_target(next);
    }
    fn save_startup_target(&mut self, mut next: Preferences) {
        next.version = crate::preferences::VERSION;
        let Some(revision) = next.revision.checked_add(1) else {
            return;
        };
        next.revision = revision;
        // Сбой не мешает подключению: цель останется прежней, причина записи
        // видна в разделе «Запуск» через preferences_warning.
        if let Err(error) = self.save_preferences(next) {
            log::warn!("Цель автоподключения не сохранена: {}", error.0);
        }
        self.startup_view();
    }
    /// Находит профиль цели по устойчивой идентичности, а не по ревизиям
    /// снимка и маршрутизации: обновление подписки с тем же сервером цель
    /// не ломает. Показывает источник цели в списке серверов.
    pub(super) async fn startup_locate(&mut self, target: &Target) -> Result<Located> {
        match self.service().schedule_generation(target.source_id).await {
            Ok(Some(_)) => {}
            Ok(None) => return Err(PROFILE_MISSING),
            Err(_) => return Err(BINDING),
        }
        self.clear_selection();
        self.state.source_id = Some(target.source_id);
        self.state.search.clear();
        self.state.favorites_only = false;
        self.state.offset = 0;
        self.page().await.map_err(|_| BINDING)?;
        match target.kind {
            ProfileKind::Server => {
                match self
                    .service()
                    .select_profile(target.profile_id, self.state.revision)
                    .await
                {
                    Ok(profile) if profile.profile.source_id == target.source_id => {
                        Ok(Located::Server(Box::new(profile)))
                    }
                    Ok(_)
                    | Err(
                        SubscriptionError::NotFound
                        | SubscriptionError::Repository(yonik_linux::RepositoryError::NotFound),
                    ) => Err(PROFILE_MISSING),
                    Err(_) => Err(BINDING),
                }
            }
            // Полные профили находятся только через страницы каталога: выбор
            // требует проверенного каталогом токена.
            ProfileKind::FullProfile => {
                loop {
                    let page = self.state.catalog_page;
                    if self.state.profiles.iter().any(|row| {
                        row.kind == "xray" && row.id == target.profile_id && row.selectable
                    }) && self
                        .catalog_selection(CatalogKind::Xray, target.profile_id, page)
                        .is_ok()
                    {
                        return Ok(Located::FullProfile {
                            source_id: target.source_id,
                            id: target.profile_id,
                        });
                    }
                    let next = self.state.offset + self.state.profiles.len();
                    if self.state.profiles.is_empty() || next >= self.state.total {
                        return Err(PROFILE_MISSING);
                    }
                    self.state.offset = next;
                    self.page().await.map_err(|_| BINDING)?;
                }
            }
        }
    }
    pub(super) async fn startup_apply(&mut self, located: Located) -> Result<()> {
        let target = located.target();
        match located {
            Located::Server(profile) => self.startup_select_profile(*profile).await?,
            Located::FullProfile { id, .. } => {
                let page = self.state.catalog_page;
                self.select_catalog(CatalogKind::Xray, id, page)
                    .await
                    .map_err(|_| BINDING)?;
            }
        }
        if self.selected_target() != Some(target) {
            return Err(BINDING);
        }
        Ok(())
    }
    pub(super) fn startup_owner_current(&self) -> bool {
        self.state
            .startup
            .custody
            .as_ref()
            .is_some_and(|guard| !guard.owner_lost())
            && self.state.startup.owner.as_ref().is_some_and(|owner| {
                // Сравнение с начальным owner, а не принятие нового inode после replacement.
                owner.matches(self.preferences_store.directory())
            })
    }
    pub(super) async fn startup_revalidate(
        &self,
        control: &Control,
        generation: u64,
    ) -> Result<()> {
        if generation != control.generation.load(Ordering::SeqCst)
            || !self.startup_owner_current()
            || self.preferences.repository_identity != self.state.startup.owner
            || self.state.preferences_durability_warning
            || self.pending.is_some()
            || self.state.pending.is_some()
        {
            return Err(BINDING);
        }
        let target = self
            .preferences
            .autoconnect_target
            .as_ref()
            .ok_or(BINDING)?;
        if self.selected_target().as_ref() != Some(target) {
            return Err(BINDING);
        }
        // Профиль перечитывается из repository: выбор в памяти не доказывает,
        // что тот же профиль остался в текущем снимке.
        let resolved = match target.kind {
            ProfileKind::Server => {
                let selected = self.selected.as_ref().ok_or(BINDING)?;
                let profile = self
                    .service()
                    .select_profile(target.profile_id, selected.snapshot_revision)
                    .await
                    .map_err(map_subscription)?;
                profile.profile.source_id
            }
            ProfileKind::FullProfile => {
                let token = self.selected_native_token.clone().ok_or(BINDING)?;
                self.service()
                    .select_catalog_profile(token)
                    .await
                    .map_err(map_subscription)?
                    .source_id
            }
        };
        if generation != control.generation.load(Ordering::SeqCst)
            || !self.startup_owner_current()
            || resolved != target.source_id
        {
            return Err(BINDING);
        }
        self.state
            .startup
            .custody
            .as_ref()
            .ok_or(BINDING)?
            .check()
            .await
            .map_err(|_| BINDING)?;
        if generation != control.generation.load(Ordering::SeqCst) || !self.startup_owner_current()
        {
            return Err(DesktopError("cancelled"));
        }
        Ok(())
    }
    pub(super) async fn startup_save(
        &mut self,
        request_id: String,
        revision: String,
        flags: (bool, bool),
        control: &Control,
        generation: u64,
    ) -> Result<()> {
        self.state.startup.request_id = Some(request_id);
        self.state.startup.error = None;
        self.state.startup.save = "pending";
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            self.startup_save_inner(&revision, flags, control, generation),
        )
        .await
        .unwrap_or(Err(DesktopError("startup_save_timeout")));
        if let Err(error) = &result {
            self.state.startup.error = Some(error.0);
            self.state.startup.save = "error";
        }
        result
    }
    async fn startup_save_inner(
        &mut self,
        revision: &str,
        (autostart, autoconnect): (bool, bool),
        control: &Control,
        generation: u64,
    ) -> Result<()> {
        if number(revision) != Some(self.preferences.revision) {
            return Err(DesktopError("startup_conflict"));
        }
        if self.state.preferences_warning {
            return Err(DesktopError("preferences_write"));
        }
        let mut next = self.preferences.clone();
        next.autostart_into_tray = autostart;
        next.autoconnect = autoconnect;
        if generation != control.generation.load(Ordering::SeqCst) {
            return Err(DesktopError("cancelled"));
        }
        next.version = crate::preferences::VERSION;
        next.revision = next
            .revision
            .checked_add(1)
            .ok_or(DesktopError("startup_conflict"))?;
        self.save_preferences(next).map_err(|error| {
            if error.key() == "preferences_conflict" {
                DesktopError("startup_conflict")
            } else {
                error
            }
        })?;
        self.startup_view();
        if self.state.preferences_durability_warning {
            self.state.startup.save = "durability_unknown";
            self.state.startup.xdg = "not_applied";
            return Ok(());
        }
        self.state.startup.save = "durable";
        // Сохранение переключателей управляет XDG и никогда не начинает Connect.
        self.state.startup.xdg = match self
            .state
            .startup
            .xdg_root
            .as_deref()
            .ok_or_else(|| std::io::Error::other("XDG недоступен"))
            .and_then(|root| crate::startup_xdg::apply(root, self.preferences.autostart_into_tray))
        {
            Ok(crate::startup_xdg::Outcome::Durable) => "applied",
            Ok(crate::startup_xdg::Outcome::PublishedDurabilityUnknown) => "durability_unknown",
            Err(_) => "error",
        };
        if self.state.startup.xdg == "error" {
            self.state.startup.error = Some("startup_xdg");
        }
        Ok(())
    }
}

/// Один barrier на Host, ограниченный общим deadline. Stop меняет generation
/// независимо от actor; после каждого await проверяем её и owner.
pub(super) async fn prepare(
    actor: &mut Actor,
    control: &Control,
    generation: u64,
) -> (Option<Envelope>, Option<SystemSession>) {
    actor.startup_view();
    if actor.preferences.autostart_into_tray
        && !actor.state.preferences_warning
        && !actor.state.preferences_durability_warning
    {
        actor.state.startup.xdg = match actor
            .state
            .startup
            .xdg_root
            .as_deref()
            .and_then(|root| crate::startup_xdg::apply(root, true).ok())
        {
            Some(crate::startup_xdg::Outcome::Durable) => "applied",
            Some(crate::startup_xdg::Outcome::PublishedDurabilityUnknown) => "durability_unknown",
            None => "error",
        };
        if actor.state.startup.xdg == "error" {
            actor.state.startup.error = Some("startup_xdg");
        }
    }
    if actor.state.startup.xdg == "durability_unknown" {
        actor
            .state
            .startup
            .xdg_durability_unknown(actor.preferences.autoconnect);
        return (None, None);
    }
    let mut planner = policy::Planner::default();
    if !actor.preferences.autoconnect {
        actor.state.startup.attempt = "off";
        return (None, None);
    }
    actor.state.startup.attempt = "pending";
    actor.emit();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        prepare_inner(actor, control, generation, &mut planner),
    )
    .await;
    match result {
        Ok(Ok(session)) => {
            actor.state.startup.attempt = "dispatched";
            (
                Some(Envelope {
                    generation,
                    tcp_generation: *control.tcp_priority.borrow(),
                    command: Command::Connect,
                }),
                session,
            )
        }
        Ok(Err(error)) => {
            actor.state.startup.block(error.0);
            (None, None)
        }
        Err(_) => {
            planner.stop();
            actor.state.startup.block("startup_timeout");
            (None, None)
        }
    }
}
/// Drop при общем deadline также отменяет вложенный read-only Flight.
struct StateQuery(Flight);
impl Drop for StateQuery {
    fn drop(&mut self) {
        self.0.cancel.send_replace(true);
        self.0.task.abort();
    }
}
async fn prepare_inner(
    actor: &mut Actor,
    control: &Control,
    generation: u64,
    planner: &mut policy::Planner,
) -> Result<Option<SystemSession>> {
    let current = || control.generation.load(Ordering::SeqCst) == generation;
    if actor.state.startup.initialization_failed
        || !current()
        || actor.state.ephemeral
        || actor.state.preferences_warning
        || actor.state.preferences_durability_warning
        || !actor.startup_owner_current()
    {
        planner.stop();
        return Err(BINDING);
    }
    // Цель появляется после первого успешного подключения.
    let target = actor
        .preferences
        .autoconnect_target
        .clone()
        .ok_or(DesktopError("startup_target_missing"))?;
    // Цель прежнего локального прокси не переводится молча в системный TUN:
    // это меняло бы сеть всей системы без согласия. Чтение её уже сбросило.
    if actor.preferences.repository_identity != actor.state.startup.owner || target.local() {
        planner.stop();
        return Err(BINDING);
    }
    actor
        .state
        .startup
        .custody
        .as_ref()
        .ok_or(BINDING)?
        .check()
        .await
        .map_err(|_| BINDING)?;
    if !current() || !actor.startup_owner_current() {
        return Err(DesktopError("cancelled"));
    }
    let located = match actor.startup_locate(&target).await {
        Err(error) if error == PROFILE_MISSING => {
            planner.stop();
            actor.forget_autoconnect_target(&target);
            return Err(error);
        }
        located => located?,
    };
    if !current() || !actor.startup_owner_current() {
        planner.stop();
        return Err(DesktopError("cancelled"));
    }
    // Тот же read-only State path, что у ручной команды SystemState.
    // Coordinator не создаёт SystemClient/Session и не получает native permit.
    let mut query = StateQuery(Flight::start(
        None,
        Operation::State,
        system_revision(actor),
        generation,
        actor.event_log.clone(),
    ));
    let result = tokio::time::timeout(Duration::from_secs(4), &mut query.0.task)
        .await
        .map_err(|_| DesktopError("startup_timeout"))?
        .map_err(|_| DesktopError("system_unavailable"))?;
    let (candidate, state) = result;
    let session = candidate.ok_or(DesktopError("system_unavailable"))?;
    if !current() || !actor.startup_owner_current() || session.owner_lost() {
        return Err(DesktopError("cancelled"));
    }
    match state.map_err(|_| DesktopError("system_unavailable"))? {
        SystemState::NoManagedPolicy => {}
        // Блокировка kill switch или ресурсы сессии прошлого запуска: снять их
        // может только пользователь («Разблокировать сеть» или «Подключить»).
        SystemState::TunnelStarting
        | SystemState::VerifiedRules
        | SystemState::RecoveryRequired => {
            return Err(DesktopError("startup_network_locked"));
        }
        SystemState::Unknown => return Err(DesktopError("startup_admission")),
    }
    actor
        .state
        .startup
        .custody
        .as_ref()
        .ok_or(BINDING)?
        .check()
        .await
        .map_err(|_| BINDING)?;
    if !current() || !actor.startup_owner_current() {
        return Err(DesktopError("cancelled"));
    }
    if actor.pending.is_some() || actor.state.pending.is_some() {
        return Err(DesktopError("startup_review_pending"));
    }
    if actor.state.can_stop {
        return Err(DesktopError("startup_session_active"));
    }
    if actor.state.system_recovery_pending {
        return Err(DesktopError("startup_network_locked"));
    }
    let decision = planner.decide(&policy::Input {
        enabled: true,
        target: Some(target),
        resolved: Some(located.target()),
        custody: policy::Custody::Ready,
        admission: policy::Admission::Eligible,
        generation,
        current_generation: control.generation.load(Ordering::SeqCst),
    });
    if !matches!(decision, policy::Decision::Connect(_)) || !actor.startup_owner_current() {
        return Err(BINDING);
    }
    actor.startup_apply(located).await?;
    if !current() || !actor.startup_owner_current() {
        return Err(DesktopError("cancelled"));
    }
    Ok(Some(session))
}

#[cfg(test)]
mod tests {
    use super::View;

    #[test]
    fn ручное_подключение_снимает_только_причину_блокировки() {
        let mut view = View::default();
        view.block("startup_profile_missing");
        view.clear_blocked_reason();
        assert!(view.blocked_reason.is_none());
        assert!(view.error.is_none());
        // Ошибку сохранения переключателей, заменившую причину, видно дальше.
        view.block("startup_target_missing");
        view.error = Some("startup_conflict");
        view.clear_blocked_reason();
        assert!(view.blocked_reason.is_none());
        assert_eq!(view.error, Some("startup_conflict"));
    }

    #[test]
    fn xdg_без_надёжности_не_выдаёт_причину_при_выключенном_автоподключении() {
        let mut off = View::default();
        off.xdg_durability_unknown(false);
        assert_eq!(off.attempt, "off");
        assert_eq!(off.error, Some("startup_xdg_unknown"));
        assert!(off.blocked_reason.is_none());

        let mut on = View::default();
        on.xdg_durability_unknown(true);
        assert_eq!(on.attempt, "blocked");
        assert_eq!(on.error, Some("startup_xdg_unknown"));
        assert_eq!(on.blocked_reason, Some("startup_xdg_unknown"));
    }

    /// Главный экран ставит перед причиной «Автоподключение не выполнено.»:
    /// причины допуска и таймаута не повторяют его и не используют
    /// внутренних терминов, а называют действие пользователя.
    #[test]
    fn причины_допуска_и_таймаута_написаны_для_пользователя() {
        let catalog: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/specs/diagnostic-message-catalog.json"
        ))
        .expect("каталог");
        let text = |key: &str| {
            catalog["messages"]
                .as_array()
                .expect("messages")
                .iter()
                .find(|item| item["message_key"] == key)
                .unwrap_or_else(|| panic!("{key} нет в каталоге"))
                .clone()
        };
        for key in [
            "startup_timeout",
            "startup_admission",
            "startup_network_locked",
            "startup_session_active",
            "startup_review_pending",
        ] {
            let item = text(key);
            let ru = item["ru"].as_str().expect("ru");
            let en = item["en"].as_str().expect("en");
            assert!(!ru.starts_with("Автоподключение"), "{key}: {ru}");
            assert!(!en.starts_with("Autoconnect"), "{key}: {en}");
            for term in ["unlock", "startup", "режим"] {
                assert!(!ru.contains(term), "{key}: {ru}");
            }
            assert!(!en.contains("startup"), "{key}: {en}");
        }
        let locked = text("startup_network_locked");
        assert!(
            locked["ru"]
                .as_str()
                .expect("ru")
                .contains("Разблокируйте сеть")
        );
        assert!(
            text("startup_timeout")["ru"]
                .as_str()
                .expect("ru")
                .contains("Подключитесь вручную")
        );
    }
}
