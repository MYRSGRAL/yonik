use yonik_desktop::editor::{Draft, RuleInput};

#[test]
fn составной_dto_сохраняет_таблицу_истинности_после_сериализации() {
    use yonik_domain::{
        Destination, DestinationFlow, Evaluation, EvaluationContext, Route, RuleOrigin,
    };
    let mut draft = Draft::default();
    draft
        .put(
            RuleInput {
                transport: None,
                platform_sources: None,
                id: 41,
                enabled: true,
                executables: vec!["/fixture/one".into(), "/fixture/two".into()],
                domains: vec!["EXAMPLE.ORG.".into(), "*.ПРИМЕР.РФ".into()],
                destinations: vec!["192.0.2.1".into(), "2001:db8::/32".into()],
                action: "block".into(),
            },
            false,
        )
        .expect("составной DTO");
    let restored = Draft::parse(&draft.json()).expect("сохранённый DTO");
    let policy = restored.policy().expect("общая политика");
    // Oracle — полная таблица трёх независимых признаков, без вызова matcher.
    for (source, source_matches) in [(Some("/fixture/two"), true), (None, false)] {
        for (host, domain_matches) in [
            ("example.org", true),
            ("a.xn--e1afmkfd.xn--p1ai", true),
            ("notexample.org", false),
        ] {
            let name = host.parse().expect("fixture domain");
            for (address, network_matches) in [
                ("192.0.2.1", true),
                ("2001:db8::1", true),
                ("192.0.2.2", false),
            ] {
                let result = policy.evaluate_destination(
                    &DestinationFlow {
                        executable: source,
                        destination: Destination::Ip {
                            address: address.parse().expect("fixture IP"),
                            name: Some(&name),
                        },
                    },
                    &EvaluationContext::default(),
                );
                let Evaluation::Decided { decision, .. } = result else {
                    panic!("literal должен дать решение: {result:?}")
                };
                let expected = if source_matches && domain_matches && network_matches {
                    (Route::Block, RuleOrigin::User(41))
                } else {
                    (Route::Proxy, RuleOrigin::Default)
                };
                assert_eq!(
                    (decision.action, decision.origin),
                    expected,
                    "{source:?} {host} {address}"
                );
            }
        }
    }
}

#[test]
fn обновление_id_сохраняет_порядок_и_решения_при_десятикратном_росте() {
    use yonik_domain::{Flow, Route, RuleOrigin};
    for count in [10_u64, 100] {
        let mut draft = Draft {
            default_action: "direct".into(),
            ..Draft::default()
        };
        for id in 1..=count {
            draft
                .put(
                    RuleInput {
                        transport: None,
                        platform_sources: None,
                        id,
                        enabled: true,
                        executables: vec![format!("/fixture/app{id}")],
                        domains: vec![],
                        destinations: vec!["192.0.2.1".into()],
                        action: "block".into(),
                    },
                    false,
                )
                .expect("добавление");
        }
        // Последнее широкое правило делает потерю/перестановку ID наблюдаемой.
        draft
            .put(
                RuleInput {
                    transport: None,
                    platform_sources: None,
                    id: count + 1,
                    enabled: true,
                    executables: vec![],
                    domains: vec![],
                    destinations: vec![],
                    action: "proxy".into(),
                },
                true,
            )
            .expect("fallback");
        let mut replacement = draft.rules[0].clone();
        replacement.action = "direct".into();
        draft.put(replacement, false).expect("обновление на месте");
        let saved = draft.json();
        let restored = Draft::parse(&saved).expect("чтение сохранённого DTO");
        let policy = restored.policy().expect("преобразование");
        assert_eq!(policy.default_action, yonik_domain::Action::Direct);
        assert_eq!(
            policy.user_rules.iter().map(|r| r.id).collect::<Vec<_>>(),
            (1..=count + 1).collect::<Vec<_>>()
        );
        for id in 1..=count {
            let path = format!("/fixture/app{id}");
            for (address, expected, origin) in [
                (
                    "192.0.2.1",
                    if id == 1 { Route::Direct } else { Route::Block },
                    RuleOrigin::User(id),
                ),
                ("192.0.2.2", Route::Proxy, RuleOrigin::User(count + 1)),
            ] {
                let decision = policy.evaluate(&Flow {
                    executable: Some(&path),
                    destination: address.parse().expect("fixture IP"),
                });
                assert_eq!((decision.action, decision.origin), (expected, origin));
            }
        }
        let mut invalid = draft.rules[0].clone();
        invalid.destinations = vec!["192.0.2.1/24".into()];
        assert!(draft.put(invalid, false).is_err());
        assert_eq!(draft.json(), saved);
        assert_eq!(restored.json(), saved);
    }
}
#[test]
fn compound_roundtrip_and_invalid_input_preserve_draft() {
    let mut draft = Draft::default();
    let rule = RuleInput {
        transport: None,
        platform_sources: None,
        id: 1,
        enabled: true,
        executables: vec!["/usr/bin/browser".into()],
        domains: vec!["*.example.org".into()],
        destinations: vec!["192.0.2.0/24".into()],
        action: "direct".into(),
    };
    draft.put(rule.clone(), false).expect("составное правило");
    let json = draft.json();
    let restored = Draft::parse(&json).expect("roundtrip");
    assert_eq!(restored.json(), json);
    assert_eq!(restored.policy().expect("Policy").user_rules.len(), 1);
    let mut invalid = rule;
    invalid.domains = vec!["bad domain".into()];
    assert!(draft.put(invalid, false).is_err());
    assert_eq!(draft.json(), json);
}
#[test]
fn broad_confirmation_ids_and_limits() {
    let mut draft = Draft::default();
    let mut rule = RuleInput {
        transport: None,
        platform_sources: None,
        id: 1,
        enabled: true,
        executables: vec![],
        domains: vec![],
        destinations: vec![],
        action: "block".into(),
    };
    assert!(draft.put(rule.clone(), false).is_err());
    draft.put(rule.clone(), true).expect("подтверждение");
    rule.id = 0;
    assert!(draft.put(rule.clone(), true).is_err());
    rule.id = 2;
    rule.executables = vec!["/bin/a".into(); 65];
    assert!(draft.put(rule, true).is_err());
    assert!(Draft::parse("{broken").is_err());
}

#[tokio::test]
async fn encrypted_draft_roundtrip_and_cas() {
    let dir = std::env::temp_dir().join(format!("yonik-editor-db-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("fixture");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("права");
    let repo = yonik_linux::EncryptedSubscriptionRepository::open(
        dir.join("draft.sqlite"),
        zeroize::Zeroizing::new([17; 32]),
    )
    .await
    .expect("БД");
    assert!(repo.routing_draft().await.expect("чтение").is_none());
    let raw = Draft::default().json().into_bytes();
    assert_eq!(
        repo.save_routing_draft(0, raw.clone())
            .await
            .expect("запись"),
        1
    );
    assert!(repo.save_routing_draft(0, b"stale".to_vec()).await.is_err());
    let (revision, restored) = repo.routing_draft().await.expect("чтение").expect("draft");
    assert_eq!(revision, 1);
    assert_eq!(*restored, raw);
    repo.close().await.expect("закрытие");
    let repo = yonik_linux::EncryptedSubscriptionRepository::open(
        dir.join("draft.sqlite"),
        zeroize::Zeroizing::new([17; 32]),
    )
    .await
    .expect("повторный запуск");
    let (_, bytes) = repo.routing_draft().await.expect("чтение").expect("запись");
    assert!(Draft::parse(std::str::from_utf8(&bytes).expect("UTF8")).is_ok());
    repo.save_routing_draft(1, b"{broken".to_vec())
        .await
        .expect("синтетическое повреждение");
    let (_, bytes) = repo
        .routing_draft()
        .await
        .expect("исходник")
        .expect("запись");
    assert!(Draft::parse(std::str::from_utf8(&bytes).expect("UTF8")).is_err());
    assert_eq!(bytes.as_slice(), b"{broken");
    repo.close().await.expect("закрытие");
    std::fs::remove_dir_all(dir).expect("очистка fixture");
}

#[test]
fn pid_is_not_a_persistent_selector() {
    assert!(Draft::parse(r#"{"version":1,"default_action":"proxy","rules":[{"id":1,"enabled":true,"executables":[],"domains":[],"destinations":[],"action":"direct","pid":1234}]}"#).is_err());
}

#[test]
fn bounded_diagnostics_keep_identity_and_disabled_semantics() {
    let mut draft = Draft::default();
    for id in 1..=3 {
        draft
            .put(
                RuleInput {
                    transport: None,
                    platform_sources: None,
                    id,
                    enabled: id != 3,
                    executables: vec![],
                    domains: vec!["example.org".into()],
                    destinations: vec![],
                    action: "direct".into(),
                },
                false,
            )
            .expect("правило");
    }
    let report = draft.diagnostics();
    assert_eq!(report["warnings"][0]["rule_id"], 2);
    assert_eq!(report["warnings"][0]["kind"], "shadowed");
    assert_eq!(report["warnings"].as_array().expect("массив").len(), 1);
    assert_eq!(report["incomplete"], false);
    draft.rules[0].destinations = vec!["192.0.2.0/24".into()];
    assert_eq!(
        draft.diagnostics()["warnings"][0]["kind"],
        "potential_overlap"
    );
    draft.rules[0].domains = (0..33).map(|i| format!("a{i}.example.org")).collect();
    assert_eq!(draft.diagnostics()["incomplete"], true);
    assert!(
        draft.diagnostics()["warnings"]
            .as_array()
            .expect("массив")
            .is_empty()
    );
}

#[test]
fn explanation_uses_evaluator_without_claiming_runtime_witness() {
    let mut draft = Draft::default();
    assert_eq!(draft.explain("192.0.2.1").expect("IP")["origin"], "Default");
    assert_eq!(
        draft.explain("example.org").expect("имя")["status"],
        "unknown"
    );
    draft
        .put(
            RuleInput {
                transport: None,
                platform_sources: None,
                id: 7,
                enabled: true,
                executables: vec![],
                domains: vec![],
                destinations: vec!["192.0.2.0/24".into()],
                action: "block".into(),
            },
            false,
        )
        .expect("правило");
    let before = draft.json();
    assert_eq!(draft.explain("192.0.2.1").expect("IP")["origin"], "User(7)");
    assert_eq!(draft.explain("192.0.2.1").expect("IP")["action"], "Block");
    assert!(draft.explain("bad domain").is_err());
    assert_eq!(draft.json(), before);
    draft.rules[0].executables.push("/fixture/app".into());
    assert_eq!(
        draft.explain("192.0.2.1").expect("нет атрибуции")["reason"],
        "application_witness_missing"
    );
}

#[test]
fn truncated_report_is_explicit_and_preserves_policy() {
    let mut draft = Draft::default();
    for id in 1..=25 {
        draft
            .put(
                RuleInput {
                    transport: None,
                    platform_sources: None,
                    id,
                    enabled: true,
                    executables: vec![],
                    domains: vec![],
                    destinations: vec![],
                    action: "proxy".into(),
                },
                true,
            )
            .expect("широкое правило");
    }
    let before = draft.json();
    let report = draft.diagnostics();
    assert_eq!(report["incomplete"], true);
    assert_eq!(report["warnings"].as_array().expect("массив").len(), 256);
    assert_eq!(draft.json(), before);
}

#[test]
fn p07_closed_v2_preserves_disabled_and_rejects_enabled_before_witness() {
    let raw = r#"{"version":2,"default_action":"direct","ru_direct":null,"rules":[{"id":41,"enabled":false,"executables":["/usr/bin/client"],"domains":[],"destinations":[],"action":"proxy","platform_sources":[{"kind":"android_package","package":"org.Example_app"}]}]}"#;
    let draft = Draft::parse(raw).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&draft.json()).unwrap(),
        serde_json::from_str::<serde_json::Value>(raw).unwrap()
    );
    assert_eq!(
        draft.policy().unwrap().user_rules[0]
            .conditions
            .platform_sources
            .len(),
        1
    );
    // Выключенное правило не мешает активации, включённое называет селектор.
    assert_eq!(draft.policy().unwrap().unsupported_selector(), None);
    let enabled = Draft::parse(&raw.replace("false", "true")).unwrap();
    assert_eq!(enabled.policy().unwrap().unsupported_selector(), Some(41));
    assert_eq!(
        enabled.explain("1.1.1.1").unwrap()["reason"],
        "unsupported_selector"
    );
    assert_eq!(enabled.explain("1.1.1.1").unwrap()["rule_id"], 41);
    for invalid in [
        raw.replace("org.Example_app", "org.1app"),
        raw.replace("android_package", "future"),
        raw.replace("\"version\":2", "\"version\":4"),
        raw.replace("\"package\":", "\"extra\":true,\"package\":"),
    ] {
        assert!(Draft::parse(&invalid).is_err());
    }
    let mut v1 = Draft::default();
    let rule = draft.rules[0].clone();
    v1.put(rule, false).unwrap();
    assert_eq!(v1.version, 2);
    assert_eq!(Draft::parse(&v1.json()).unwrap().json(), v1.json());
}

#[tokio::test]
async fn p07_migration_cas_reopen() {
    let dir = std::env::temp_dir().join(format!("yonik-p07-migration-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join("draft.sqlite");
    let repo = yonik_linux::EncryptedSubscriptionRepository::open(
        path.clone(),
        zeroize::Zeroizing::new([29; 32]),
    )
    .await
    .unwrap();
    assert!(repo.routing_draft().await.unwrap().is_none());
    let mut draft = Draft::default();
    let original = draft.json().into_bytes();
    assert_eq!(
        repo.save_routing_draft(0, original.clone()).await.unwrap(),
        1
    );
    draft
        .put(
            RuleInput {
                transport: None,
                id: 41,
                enabled: false,
                executables: vec![],
                domains: vec![],
                destinations: vec![],
                action: "proxy".into(),
                platform_sources: Some(vec![
                    yonik_engine::platform_source::PlatformSourceInput::AndroidPackage {
                        package: "org.example.app".into(),
                    },
                ]),
            },
            false,
        )
        .unwrap();
    repo.close().await.unwrap();
    let backup = dir.join("v3-backup.sqlite");
    yonik_linux::EncryptedSubscriptionRepository::backup_closed(
        path.clone(),
        backup.clone(),
        zeroize::Zeroizing::new([29; 32]),
    )
    .await
    .unwrap();
    let repo = yonik_linux::EncryptedSubscriptionRepository::open(
        path.clone(),
        zeroize::Zeroizing::new([29; 32]),
    )
    .await
    .unwrap();
    let migrated = draft.json().into_bytes();
    assert!(
        repo.save_routing_draft_v2(0, migrated.clone(), Some(backup.clone()))
            .await
            .is_err()
    );
    let (revision, bytes) = repo.routing_draft().await.unwrap().unwrap();
    assert_eq!(revision, 1);
    assert_eq!(*bytes, original);
    assert_eq!(
        repo.save_routing_draft_v2(1, migrated.clone(), Some(backup.clone()))
            .await
            .unwrap(),
        2
    );
    repo.close().await.unwrap();
    let repo =
        yonik_linux::EncryptedSubscriptionRepository::open(path, zeroize::Zeroizing::new([29; 32]))
            .await
            .unwrap();
    let (revision, bytes) = repo.routing_draft().await.unwrap().unwrap();
    assert_eq!(revision, 2);
    assert_eq!(*bytes, migrated);
    assert_eq!(
        Draft::parse(std::str::from_utf8(&bytes).unwrap())
            .unwrap()
            .version,
        2
    );
    repo.close().await.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn p07_bounds_and_v2_required_field() {
    use yonik_engine::platform_source::PlatformSourceInput;
    let rule = RuleInput {
        transport: None,
        id: 1,
        enabled: false,
        executables: vec![],
        domains: vec![],
        destinations: vec![],
        action: "direct".into(),
        platform_sources: Some(
            (0..16)
                .map(|n| PlatformSourceInput::AndroidPackage {
                    package: format!("org.app{n}"),
                })
                .collect(),
        ),
    };
    let mut draft = Draft {
        version: 2,
        rules: vec![rule.clone()],
        default_action: "direct".into(),
        ..Draft::default()
    };
    assert!(draft.policy().is_ok());
    draft.rules[0]
        .platform_sources
        .as_mut()
        .unwrap()
        .push(PlatformSourceInput::AndroidPackage {
            package: "org.extra".into(),
        });
    assert!(draft.policy().is_err());
    draft.rules = (1..=256)
        .map(|id| {
            let mut r = rule.clone();
            r.id = id;
            r
        })
        .collect();
    assert!(draft.policy().is_ok());
    draft.rules.push({
        let mut r = rule;
        r.id = 257;
        r
    });
    assert!(draft.policy().is_err());
    assert!(Draft::parse(r#"{"version":2,"rules":[{"id":1,"enabled":false,"executables":[],"domains":[],"destinations":[],"action":"direct"}],"default_action":"direct"}"#).is_err());
}

#[test]
fn explain_использует_разрешённый_preset_и_p07_guard() {
    use yonik_domain::{Action, AndroidPackageId, Conditions, PlatformSource, Rule};
    let draft = Draft::parse(
        &serde_json::json!({"version":2,"rules":[],"default_action":"proxy",
        "ru_direct":{"snapshot":"a".repeat(64),"enabled":true}})
        .to_string(),
    )
    .unwrap();
    assert!(draft.policy().is_err());
    let resolved = || {
        let mut policy = draft.base_policy().unwrap();
        policy.preset_rules.push(Rule {
            id: 77,
            enabled: true,
            action: Action::Direct,
            conditions: Conditions {
                destinations: vec!["192.0.2.0/24".parse().unwrap()],
                ..Conditions::default()
            },
        });
        policy
    };
    let result = draft.explain_with_policy("192.0.2.1", resolved()).unwrap();
    assert_eq!(result["status"], "fixture");
    assert_eq!(result["action"], "Direct");
    assert_eq!(result["origin"], "Preset(77)");
    let mut policy = resolved();
    policy.preset_rules[0]
        .conditions
        .platform_sources
        .push(PlatformSource::AndroidPackage {
            package: AndroidPackageId::parse("org.example.app").unwrap(),
        });
    let result = draft.explain_with_policy("192.0.2.1", policy).unwrap();
    assert_eq!(result["status"], "unsupported");
    assert_eq!(result["reason"], "unsupported_selector");
    assert_eq!(result["rule_id"], 77);
}

#[test]
fn транспорт_v3_редактор_roundtrip_и_отказ_активации() {
    let raw = r#"{"version":3,"default_action":"proxy","rules":[{"id":1,"enabled":false,"executables":["/fixture/app"],"domains":["example.org"],"destinations":["192.0.2.0/24"],"action":"block","platform_sources":[],"transport":{"transport_protocols":["tcp"],"destination_ports":[[443,443]]}}]}"#;
    let mut draft = Draft::parse(raw).unwrap();
    let before: serde_json::Value = serde_json::from_str(&draft.json()).unwrap();
    let mut rule = draft.rules[0].clone();
    rule.domains = vec!["other.example".into()];
    draft.put(rule, false).unwrap();
    let policy = draft.policy().unwrap();
    assert!(policy.user_rules[0].conditions.transport.constrained());
    assert_eq!(policy.unsupported_transport(), None);
    let after = Draft::parse(&draft.json()).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&after.json()).unwrap()["rules"][0]["transport"],
        before["rules"][0]["transport"]
    );
    draft.rules[0].enabled = true;
    assert_eq!(draft.policy().unwrap().unsupported_transport(), Some(1));
    assert!(Draft::parse(&raw.replace("\"version\":3", "\"version\":2")).is_err());
}

#[test]
fn режим_старого_черновика_сохраняет_его_поведение() {
    use yonik_desktop::editor::{PresetReference, RoutingMode};
    let parse = |enabled: &str| {
        Draft::parse(&format!(
            r#"{{"version":1,"rules":[{{"id":1,"enabled":{enabled},"executables":[],"domains":["example.org"],"destinations":[],"action":"direct"}}],"default_action":"proxy"}}"#
        ))
        .expect("черновик")
    };
    // Пустой черновик и выключенные правила отправляли всё в прокси.
    assert_eq!(Draft::default().effective_mode(), RoutingMode::All);
    assert_eq!(parse("false").effective_mode(), RoutingMode::All);
    // Включённое правило, RU Direct, сети VPN или другой «Остальной трафик» —
    // «По правилам».
    assert_eq!(parse("true").effective_mode(), RoutingMode::Rules);
    let mut draft = Draft {
        ru_direct: Some(PresetReference {
            snapshot: "a".repeat(64),
            enabled: true,
        }),
        ..Draft::default()
    };
    assert_eq!(draft.effective_mode(), RoutingMode::Rules);
    assert!(draft.active_preset().is_some());
    draft.ru_direct.as_mut().expect("ссылка").enabled = false;
    assert_eq!(draft.effective_mode(), RoutingMode::All);
    let draft = Draft {
        local_vpn_direct: true,
        ..Draft::default()
    };
    assert_eq!(draft.effective_mode(), RoutingMode::Rules);
    let mut draft = Draft {
        default_action: "direct".into(),
        ..Draft::default()
    };
    assert_eq!(draft.effective_mode(), RoutingMode::Rules);
    // Явный выбор сильнее вывода; LAN без выбора включена.
    draft.mode = Some(RoutingMode::All);
    assert_eq!(draft.effective_mode(), RoutingMode::All);
    assert!(Draft::default().effective_lan());
}

#[test]
fn lan_без_выбора_выключена_у_черновика_с_правилом_по_программе() {
    let parse = |enabled: bool| {
        Draft::parse(&format!(
            r#"{{"version":1,"rules":[{{"id":1,"enabled":{enabled},"executables":["/usr/bin/firefox"],"domains":[],"destinations":[],"action":"direct"}}],"default_action":"proxy","ru_direct":null}}"#
        ))
        .expect("черновик")
    };
    // До обновления такой черновик подключался без исключений: LAN по
    // умолчанию закрыла бы Connect причиной routing_exclusions_app_rules.
    let mut draft = parse(true);
    assert_eq!(draft.lan_direct, None);
    assert!(draft.has_app_rules());
    assert!(!draft.effective_lan());
    // Выключенное правило атрибуции не требует.
    assert!(parse(false).effective_lan());
    assert!(Draft::default().effective_lan());
    // Явный выбор главнее умолчания.
    draft.lan_direct = Some(true);
    assert!(draft.effective_lan());
    let plain = Draft {
        lan_direct: Some(false),
        ..Draft::default()
    };
    assert!(!plain.effective_lan());
}

#[test]
fn черновик_без_выбора_пишется_без_новых_полей() {
    let raw = r#"{"version":1,"rules":[],"default_action":"proxy","ru_direct":null}"#;
    let draft = Draft::parse(raw).expect("черновик");
    assert_eq!(draft.json(), raw);
    assert_eq!(draft.mode, None);
    assert_eq!(draft.lan_direct, None);
    let mut chosen = draft.clone();
    chosen.mode = Some(yonik_desktop::editor::RoutingMode::All);
    chosen.lan_direct = Some(false);
    let value: serde_json::Value = serde_json::from_str(&chosen.json()).expect("JSON");
    assert_eq!(value["mode"], "all");
    assert_eq!(value["lan_direct"], false);
    assert_eq!(
        Draft::parse(&chosen.json()).expect("roundtrip").json(),
        chosen.json()
    );
    let unknown = raw.replace("\"ru_direct\"", "\"mode\":\"global\",\"ru_direct\"");
    assert!(Draft::parse(&unknown).is_err());
}

#[test]
fn новая_установка_по_правилам_с_ru_direct_и_исключениями() {
    use yonik_desktop::editor::RoutingMode;
    let snapshot = "c".repeat(64);
    let draft = Draft::new_install(&snapshot);
    assert_eq!(draft.effective_mode(), RoutingMode::Rules);
    assert!(draft.effective_lan() && draft.local_vpn_direct);
    let reference = draft.active_preset().expect("RU Direct");
    assert!(reference.enabled && reference.snapshot == snapshot);
    assert_eq!(draft.default_action, "proxy");
    assert!(draft.rules.is_empty());
    assert!(Draft::parse(&draft.json()).is_ok());
    // Новых полей нет: черновик, сохранённый при первом запуске, читают и
    // прежние сборки.
    let value: serde_json::Value = serde_json::from_str(&draft.json()).expect("JSON");
    assert!(value.get("mode").is_none() && value.get("lan_direct").is_none());
    // «Всё через VPN» не применяет список, но не стирает ссылку.
    let mut all = draft.clone();
    all.mode = Some(RoutingMode::All);
    assert!(all.active_preset().is_none());
    assert!(all.ru_direct_enabled());
}

#[test]
fn адрес_возможного_исключения_не_объясняется_политикой() {
    // LAN по умолчанию включена, сети других VPN выключены: helper исключает
    // только диапазоны LAN, а CGNAT идёт по политике (ADR-015).
    let mut draft = Draft::default();
    for address in [
        "192.168.1.10",
        "10.1.2.3",
        "169.254.1.1",
        "fd00::1",
        "fe80::1",
    ] {
        assert_eq!(
            draft.explain(address).expect("IP")["reason"],
            "helper_exclusion",
            "{address}"
        );
    }
    for address in ["100.64.0.1", "8.8.8.8"] {
        let explained = draft.explain(address).expect("IP");
        assert_eq!(explained["origin"], "Default", "{address}");
        assert!(explained.get("caveat").is_none(), "{address}");
    }
    draft.lan_direct = Some(false);
    assert_eq!(
        draft.explain("192.168.1.10").expect("IP")["origin"],
        "Default"
    );
    // Сети других VPN: непубличные диапазоны с CGNAT не доказаны, link-local
    // подсетью VPN не бывает, а публичная подсеть другого VPN возможна.
    draft.local_vpn_direct = true;
    for address in ["10.1.2.3", "100.64.0.1", "fd00::1"] {
        assert_eq!(
            draft.explain(address).expect("IP")["reason"],
            "helper_exclusion",
            "{address}"
        );
    }
    let link_local = draft.explain("169.254.1.1").expect("IP");
    assert_eq!(link_local["origin"], "Default");
    assert!(link_local.get("caveat").is_none());
    let public = draft.explain("198.51.100.5").expect("IP");
    assert_eq!(public["status"], "fixture");
    assert_eq!(public["origin"], "Default");
    assert_eq!(public["caveat"], "local_vpn_exclusion");
    assert!(
        draft
            .explain("example.org")
            .expect("имя")
            .get("caveat")
            .is_none(),
        "имя без DNS не объясняется"
    );
}

#[test]
fn отпечаток_меняется_только_с_действующей_политикой() {
    use yonik_desktop::editor::{PresetReference, RoutingMode};
    let mut draft = Draft {
        mode: Some(RoutingMode::Rules),
        ..Draft::default()
    };
    draft
        .put(
            RuleInput {
                transport: None,
                platform_sources: None,
                id: 7,
                enabled: true,
                executables: vec![],
                domains: vec![],
                destinations: vec!["192.0.2.0/24".into()],
                action: "direct".into(),
            },
            false,
        )
        .expect("правило");
    let rules = draft.effective_fingerprint();
    assert_eq!(draft.clone().effective_fingerprint(), rules);
    // Выключенное правило не действует: его правка политику не меняет.
    let mut disabled = draft.clone();
    disabled.rules[0].enabled = false;
    let without = disabled.effective_fingerprint();
    assert_ne!(without, rules);
    disabled.rules[0].destinations = vec!["198.51.100.0/24".into()];
    assert_eq!(disabled.effective_fingerprint(), without);
    // «Остальной трафик», RU Direct и исключения действуют.
    let mut changed = draft.clone();
    changed.default_action = "block".into();
    assert_ne!(changed.effective_fingerprint(), rules);
    let mut changed = draft.clone();
    changed.ru_direct = Some(PresetReference {
        snapshot: "c".repeat(64),
        enabled: true,
    });
    assert_ne!(changed.effective_fingerprint(), rules);
    let mut changed = draft.clone();
    changed.lan_direct = Some(false);
    assert_ne!(changed.effective_fingerprint(), rules);
    // «Всё через VPN» не применяет правила и RU Direct, но исключения — да.
    let mut all = draft.clone();
    all.mode = Some(RoutingMode::All);
    let everything = all.effective_fingerprint();
    assert_ne!(everything, rules);
    all.rules.clear();
    all.ru_direct = Some(PresetReference {
        snapshot: "c".repeat(64),
        enabled: true,
    });
    all.default_action = "direct".into();
    assert_eq!(all.effective_fingerprint(), everything);
    all.local_vpn_direct = true;
    assert_ne!(all.effective_fingerprint(), everything);
}
