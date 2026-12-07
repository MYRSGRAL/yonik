//! Чистая модель startup: снимки не являются разрешением на исполнение Connect.

use serde::{Deserialize, Serialize};

/// Ядро цели версий настроек 1–3: читается, не записывается и на подключение
/// не влияет (ядро desktop — всегда Xray, ADR-016).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    Xray,
    SingBox,
}
/// Режим цели версий настроек 1–3. Цель локального прокси при чтении
/// сбрасывается: она не переводится молча в системный TUN (ADR-011).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Local,
    System,
}
/// Вид профиля цели: сервер подписки или полный профиль Xray. Идентификаторы
/// двух видов независимы, поэтому вид входит в идентичность цели.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileKind {
    #[default]
    Server,
    FullProfile,
}

/// Цель автоподключения — последний успешно подключённый профиль (ADR-016).
/// Идентичность устойчива к обновлению подписки: repository сохраняет `id`
/// профиля, пока сервер с тем же отпечатком остаётся в источнике, и удаляет
/// его вместе с сервером. Совпадение полей не доказывает identity repository
/// и не заменяет resolve.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub source_id: i64,
    pub profile_id: i64,
    #[serde(default)]
    pub kind: ProfileKind,
    // Поля цели версий 1–3 привязывали её к ревизиям снимка и маршрутизации,
    // поэтому цель ломалась после любого обновления. Читаются, не записываются.
    #[serde(default, skip_serializing)]
    source_generation: Option<i64>,
    #[serde(default, skip_serializing)]
    snapshot_generation: Option<i64>,
    #[serde(default, skip_serializing)]
    snapshot_revision: Option<i64>,
    #[serde(default, skip_serializing)]
    routing_revision: Option<i64>,
    #[serde(default, skip_serializing)]
    engine: Option<Engine>,
    #[serde(default, skip_serializing)]
    mode: Option<Mode>,
}
impl Target {
    pub fn new(source_id: i64, profile_id: i64, kind: ProfileKind) -> Self {
        Self {
            source_id,
            profile_id,
            kind,
            source_generation: None,
            snapshot_generation: None,
            snapshot_revision: None,
            routing_revision: None,
            engine: None,
            mode: None,
        }
    }
    pub fn valid(&self) -> bool {
        self.source_id > 0
            && self.profile_id > 0
            && [
                self.source_generation,
                self.snapshot_generation,
                self.snapshot_revision,
                self.routing_revision,
            ]
            .into_iter()
            .flatten()
            .all(|value| value >= 0)
    }
    /// Цель в формате v4: без полей прежних версий.
    pub fn current(&self) -> bool {
        *self == Self::new(self.source_id, self.profile_id, self.kind)
    }
    /// Цель прежнего локального прокси.
    pub fn local(&self) -> bool {
        self.mode == Some(Mode::Local)
    }
    /// Перенос цели версий 1–3: остаётся только устойчивая идентичность.
    /// Цель локального прокси сбрасывается: новую запишет следующее успешное
    /// подключение через TUN.
    pub fn migrated(self) -> Option<Self> {
        (!self.local()).then(|| Self::new(self.source_id, self.profile_id, self.kind))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Custody {
    Unknown,
    Ready,
    Ephemeral,
    Locked,
    Unavailable,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Unknown,
    Eligible,
    Blocked,
    Recovery,
    ForeignActive,
}

/// Снимки проверок, НЕ permit. Будущий dispatcher обязан заново проверить
/// repository identity, custody owner, policy/N5 admission и generation после await.
pub struct Input {
    pub enabled: bool,
    pub target: Option<Target>,
    pub resolved: Option<Target>,
    pub custody: Custody,
    pub admission: Admission,
    pub generation: u64,
    pub current_generation: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Generation,
    Binding,
    Custody,
    Admission,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Noop,
    Blocked(Reason),
    /// Рекомендация повторить реальные gates; не команда и не authority.
    Connect(Target),
}
/// Один экземпляр на lifetime host. Нет reset/rearm по network/key/tray events.
#[derive(Default)]
pub struct Planner {
    consumed: bool,
}
impl Planner {
    pub fn stop(&mut self) {
        self.consumed = true;
    }
    /// Вызывать на startup barrier или его deadline. Отказ окончателен для host.
    pub fn decide(&mut self, input: &Input) -> Decision {
        if self.consumed {
            return Decision::Noop;
        }
        self.consumed = true;
        if !input.enabled {
            return Decision::Noop;
        }
        if input.generation != input.current_generation {
            return Decision::Blocked(Reason::Generation);
        }
        if input.custody != Custody::Ready {
            return Decision::Blocked(Reason::Custody);
        }
        if input.admission != Admission::Eligible {
            return Decision::Blocked(Reason::Admission);
        }
        match (&input.target, &input.resolved) {
            // Цель локального прокси (до ADR-011) не переводится молча в TUN.
            (Some(target), _) if target.local() => Decision::Blocked(Reason::Binding),
            (Some(target), Some(resolved)) if target.valid() && target == resolved => {
                Decision::Connect(target.clone())
            }
            _ => Decision::Blocked(Reason::Binding),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Admission, Custody, Decision, Input, Planner, ProfileKind, Reason, Target};

    fn target() -> Target {
        Target::new(1, 2, ProfileKind::Server)
    }
    fn input() -> Input {
        Input {
            enabled: true,
            target: Some(target()),
            resolved: Some(target()),
            custody: Custody::Ready,
            admission: Admission::Eligible,
            generation: 7,
            current_generation: 7,
        }
    }
    /// Цель версии 3 в том виде, в каком её записывала прежняя сборка.
    fn v3(mode: &str, engine: &str) -> Target {
        serde_json::from_value(serde_json::json!({
            "source_id": 1, "profile_id": 2, "source_generation": 3,
            "snapshot_generation": 4, "snapshot_revision": 5, "routing_revision": 6,
            "engine": engine, "mode": mode
        }))
        .expect("цель v3")
    }
    #[test]
    fn попытка_одна_stop_на_весь_host() {
        let mut host = Planner::default();
        assert_eq!(host.decide(&input()), Decision::Connect(target()));
        assert_eq!(host.decide(&input()), Decision::Noop);
        let mut host = Planner::default();
        host.stop();
        for _ in 0..3 {
            assert_eq!(host.decide(&input()), Decision::Noop);
        }
        assert_eq!(
            Planner::default().decide(&input()),
            Decision::Connect(target())
        );
    }
    #[test]
    fn цель_v3_переносится_по_идентичности_а_local_сбрасывается() {
        // Ревизии, ядро и режим прежней цели отбрасываются: остаётся сервер.
        for engine in ["xray", "sing_box"] {
            let migrated = v3("system", engine).migrated().expect("цель TUN");
            assert_eq!(migrated, target());
            assert!(migrated.current());
            assert_eq!(
                serde_json::to_value(&migrated).expect("JSON"),
                serde_json::json!({"source_id": 1, "profile_id": 2, "kind": "server"})
            );
        }
        let local = v3("local", "xray");
        assert!(local.valid() && !local.current() && local.local());
        assert_eq!(local.clone().migrated(), None);
        // Несмигрированная цель локального прокси не подключается и через TUN.
        for resolved in [Some(local.clone()), Some(target()), None] {
            let mut i = input();
            i.target = Some(local.clone());
            i.resolved = resolved;
            let mut p = Planner::default();
            assert_eq!(p.decide(&i), Decision::Blocked(Reason::Binding));
            // Отказ окончателен: повтор с исправленной целью уже не подключает.
            assert_eq!(p.decide(&input()), Decision::Noop);
        }
        let mut raw = serde_json::json!({
            "source_id": 1, "profile_id": 2, "source_generation": -1,
            "snapshot_generation": 4, "snapshot_revision": 5, "routing_revision": 6,
            "engine": "xray", "mode": "system"
        });
        assert!(
            !serde_json::from_value::<Target>(raw.clone())
                .expect("форма")
                .valid()
        );
        raw["unknown"] = true.into();
        assert!(serde_json::from_value::<Target>(raw).is_err());
    }
    #[test]
    fn вид_профиля_входит_в_идентичность() {
        let full = Target::new(1, 2, ProfileKind::FullProfile);
        assert_eq!(
            serde_json::to_value(&full).expect("JSON")["kind"],
            "full_profile"
        );
        let mut i = input();
        i.resolved = Some(full);
        assert_eq!(
            Planner::default().decide(&i),
            Decision::Blocked(Reason::Binding)
        );
    }
    #[test]
    fn off_не_подключает_и_invalid_target_отклоняется() {
        let mut i = input();
        i.enabled = false;
        let mut p = Planner::default();
        assert_eq!(p.decide(&i), Decision::Noop);
        assert_eq!(p.decide(&input()), Decision::Noop);
        i = input();
        i.target = Some(Target::new(0, 2, ProfileKind::Server));
        i.resolved = i.target.clone();
        assert_eq!(
            Planner::default().decide(&i),
            Decision::Blocked(Reason::Binding)
        );
    }
    #[test]
    fn все_отказы_закрыты_и_не_повторяются() {
        for custody in [
            Custody::Unknown,
            Custody::Ephemeral,
            Custody::Locked,
            Custody::Unavailable,
        ] {
            let mut i = input();
            i.custody = custody;
            let mut p = Planner::default();
            assert_eq!(p.decide(&i), Decision::Blocked(Reason::Custody));
            assert_eq!(p.decide(&input()), Decision::Noop);
        }
        for admission in [
            Admission::Unknown,
            Admission::Blocked,
            Admission::Recovery,
            Admission::ForeignActive,
        ] {
            let mut i = input();
            i.admission = admission;
            assert_eq!(
                Planner::default().decide(&i),
                Decision::Blocked(Reason::Admission)
            );
        }
        let mut i = input();
        i.current_generation += 1;
        assert_eq!(
            Planner::default().decide(&i),
            Decision::Blocked(Reason::Generation)
        );
        i = input();
        i.resolved = None;
        assert_eq!(
            Planner::default().decide(&i),
            Decision::Blocked(Reason::Binding)
        );
        for resolved in [
            Target::new(2, 2, ProfileKind::Server),
            Target::new(1, 3, ProfileKind::Server),
            Target::new(1, 2, ProfileKind::FullProfile),
        ] {
            let mut i = input();
            i.resolved = Some(resolved);
            assert_eq!(
                Planner::default().decide(&i),
                Decision::Blocked(Reason::Binding)
            );
        }
    }
}
