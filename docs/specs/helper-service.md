# Версионный helper service

Срез P12: отдельный `yonik-helper`, canonical system D-Bus и доверенный host
для durable public-protection. Это режим явной блокировки публичного трафика;
он ещё не является VPN-сессией и не подключён к GUI.

## Закрытый IPC v1

Bus/interface: `cloud.highpriority.yonik.Network1`.
Object: `/cloud/highpriority/yonik/Network`. Каждый метод принимает и возвращает
одну JSON-строку, application body ограничен 64 KiB. DTO запрещают неизвестные
поля. Отправитель и UID берутся из входящего D-Bus сообщения и credentials daemon;
UID, пути, ifindex, argv, policy JSON и сетевые команды клиент не передаёт.

- `Prepare`: `{version:1,mode:"public_protection",allow_lan:false}` возвращает
  одноразовый handle после свежей `manage-network` авторизации. Host читает
  topology, выполняет `nft -c` без применения и привязывает artifact к поколению.
- `Apply`: `{version:1,handle:[32 bytes]}` заново авторизует того же peer,
  проверяет context/digest/TTL и применяет durable policy. Попытка одноразовая.
- `Stop`: `{version:1}` заново проверяет `manage-network`, инвалидирует старые
  artifacts и сохраняет явно включённую публичную блокировку.
- `Unlock`: `{version:1}` требует отдельную свежую `unlock-network` авторизацию;
  снимает только собственные подтверждённые правила через durable intent.
- `State`: `{version:1}` сверяет фактические правила с журналом владельца.
- `Capabilities`: `{version:1}` сообщает `public_protection:true`,
  `system_tun`, `allow_lan:false`. `system_tun` — legacy-флаг: `true` только у
  standalone helper (OpenRC/runit), под systemd `false`. Клиент не отказывает по
  нему сам: политику без атрибуции он отправляет в Prepare, и допустимость решает
  helper. Для политики с атрибуцией клиент дополнительно спрашивает
  `NativePrepareEligibilityV1` и при отказе показывает `attribution_unavailable`.

«Свежая авторизация» означает новый запрос polkit на каждый мутирующий вызов,
а не диалог пароля. По умолчанию оба действия разрешены активной локальной
сессии без пароля (`allow_active=yes`); неактивные и удалённые (SSH) сессии
получают отказ (`allow_inactive=no`, `allow_any=no`). Процесс того же
пользователя без собственной logind-сессии (cron, `systemd --user`, контейнеры)
polkit относит к его графической сессии, поэтому отказа не получает.
Администратор ужесточает это
правилом `rules.d`, см. [неявные разрешения](helper-authorization.md#неявные-разрешения).

### Ошибки и причина отказа

Ошибка возвращается как D-Bus error `cloud.highpriority.yonik.Network1.Error`
с телом `{version:1,error:"<код>"}`. Коды: `invalid_request`, `unsupported`,
`busy`, `authorization`, `invalid_handle`, `stale`, `timeout`, `cancelled`,
`unavailable`.

Отказ `unsupported` может нести необязательное поле `reason` из закрытого
перечня (`UnsupportedReason`):

| `reason` | Смысл |
|---|---|
| `policy` | политика маршрутизации не поддерживается выбранным путём helper |
| `attribution_unavailable` | атрибуция приложений недоступна |
| `server_endpoint` | адрес или транспорт сервера непригоден для TUN |
| `server_name_unresolved` | штатный DNS ответил NXDOMAIN или REFUSED на имя сервера |
| `resolver_layout` | схема системного DNS не поддержана |
| `resolver_tls` | DNS-over-TLS резолвера нельзя безопасно обслужить |
| `vpn_conflict` | маршрут к прокси или DNS конфликтует с другим VPN |
| `proxy_route` | маршрут к серверу прокси непригоден для закрепления |
| `dns_route` | маршрут к системному DNS идёт не через допустимый линк |
| `engine_config_rejected` | ядро прокси отвергло конфигурацию при проверке |
| `dns_publication` | DNS туннеля или Fake DNS нельзя опубликовать в systemd-resolved: `~.` или нужные домены заняты глобально или другим VPN (без Fake DNS проверяется в Prepare и повторно при Apply) |
| `local_exclusion_too_broad` | подсеть другого VPN для исключения из TUN шире /8 (IPv4) или /16 (IPv6), а с публичными адресами — шире /16 или /32 |
| `local_exclusion_overlap` | подсеть другого VPN пересекает адреса TUN, fake-пулы, адрес прокси или DNS bootstrap |
| `local_exclusion_limit` | исключений LAN или других VPN больше, чем допускают журнал, RPDB или nftables |

Правила совместимости:

- клиент обязан принимать отсутствие `reason` (helper прежней версии или отказ
  без уточнения) и незнакомое значение; оба случая — отказ без уточнения, а не
  ошибка протокола;
- `reason` у других кодов клиент игнорирует;
- новый вариант добавляется только вместе с разбором клиента и текстом desktop;
- клиент прежней версии запрещает неизвестные поля и примет уточнённый отказ
  как ошибку протокола (`system_unavailable` вместо `system_unsupported`). GUI и
  helper ставятся одним пакетом, поэтому отдельная capability не вводится;
- начиная с поля `reason` клиент игнорирует неизвестные поля ответа об ошибке
  (ADR-017): `version` и `error` обязательны, лимит размера сохраняется. Ответы
  об успехе по-прежнему закрыты;
- ошибку протокола, в том числе несовпадение `version`, desktop показывает как
  `system_version_mismatch` с советом перезапустить помощник или приложение:
  после обновления пакета прежний helper работает до перезапуска юнита (O-16).

### Журнал отказов Prepare/Apply

На каждый отказ `Prepare`, `PrepareBundleV1`, `PrepareFullProfileV1` или `Apply`
системного профиля helper пишет в stderr (journal при systemd) одну строку с
приоритетом sd-daemon `LOG_WARNING`:

```
<4>yonik-helper: <операция> failed stage=<стадия> error=<код> reason=<причина|none>
```

`операция` — `prepare`, `prepare_bundle`, `prepare_full` или `apply`.

`stage` — первая стадия операции, вернувшая ошибку (идентификатор из
фиксированного набора в коде helper); если стадия не отмечена, выводится имя
операции. Сбои, которые helper проглатывает (например, чтение DHCP-лизинга), стадию
не отмечают. Адреса, имена, пути, UID и конфигурация в строку не
попадают. Не более 10 строк за 60 секунд; пропущенные строки учитываются полем
`suppressed=<n>` следующей записи. Посмотреть: `journalctl -u yonik-helper`.

Состояния: `no_managed_policy`, `verified_rules`, `recovery_required`, `unknown`.
`verified_rules` означает совпадение правил и актуальность bindings текущего
процесса; оно не подтверждает полноценную TUN/DNS-сессию. После перезапуска
найденные старые правила дают `recovery_required`, а не ложное подключение.

LAN временно отклоняется до авторизации: без live-reconciler старый разрешающий
prefix/ifindex мог бы остаться после смены сети. Deny-only разрешает loopback и
ограниченный link-local NDP; обычный TCP/UDP по IPv4/IPv6 блокируется.

## Сериализация и хранение

Не более четырёх обслуживаемых RPC одновременно; подготовленные artifacts
используют существующие общие лимиты и TTL. Ожидание интерактивного polkit не
удерживает mutex host. Apply захватывает его после свежей авторизации, в callback
проверки context, и сохраняет до завершения эффекта. State отвечает Busy при
реальном занятом host. Отсоединение peer удаляет его handles.

Файловый I/O/fsync и nft исполняются в blocking-задаче со своим runtime. Отмена
вызывающего future не отпускает backend mutex до окончания durable перехода и
reap процесса. Executor дополнительно сериализует nft в пределах процесса.

Host использует только `/run/yonik/network`; владельца восстанавливает из
защищённого журнала. Смена UID допустима лишь для пустого журнала без ресурсов и
политики. Namespace журнала должен совпасть с текущим. Случайный process seed и
монотонный authorization epoch инвалидируют контекст при изменении состояния.
Legacy polkit IDs `cloud.highpriority.tofu.manage-network` и
`cloud.highpriority.tofu.unlock-network` сохраняются для совместимости.

## Межпроцессный lifecycle

Файлы `packaging/` описывают root systemd unit, D-Bus activation/config и polkit.

Helper запускается только D-Bus-активацией: у unit нет секции `[Install]`, он не
включается при загрузке и не занимает root-процесс, пока клиент не нужен. Запускает
его клиент (`SystemClient::system` / `on_connection`) при каждом подключении:

1. `org.freedesktop.DBus.StartServiceByName(name, 0)`. Ответы 1 (`SUCCESS`) и 2
   (`ALREADY_RUNNING`) — успех. Ошибка активации (`ServiceUnknown`, `Spawn.*`,
   сбой unit) сама по себе не фатальна: решает следующий шаг, а её причина
   возвращается клиенту, если имени нет. Ожидание активации ограничено общим
   deadline и отменой подключения; брошенный вызов не прерывает старт в шине.
2. Подписка на `NameOwnerChanged` для имени, затем `GetNameOwner` закрепляет
   unique name владельца. Все RPC идут на закреплённый unique name, проверяют
   `sender` ответа и повторяют `GetNameOwner` после ответа; ни RPC, ни эти
   проверки новый экземпляр не активируют. Session-bus fallback нет.
3. Сигнал захвата имени закреплённым владельцем (`new == pinned`, обычно
   `"" -> pinned` от только что выполненной активации) потерей не считается:
   unique names на одной шине не переиспользуются. Любое другое изменение
   владельца, ошибка разбора, переполнение очереди или конец потока необратимо
   инвалидируют клиента (`OwnerLost`); GUI создаёт новый, и тот при необходимости
   снова активирует helper (в том числе после падения до `Restart=on-failure`).

Standalone-раскладка activation-файл не ставит: там `StartServiceByName` отвечает
`ServiceUnknown`, и клиент работает с уже запущенным helper, как раньше.

Сервис требует unified cgroup v2. `ExecStartPre` и entrypoint до эффектов проверяют
фиксированный cgroup через FD-relative NOFOLLOW: никаких чужих живых PID в своей
группе и потомках. Чтения, обход и глубина ограничены; неизвестность даёт отказ.
`KillMode=control-group`, bounded Stop и SIGKILL убирают прежних workers до нового
старта. Проверка не доказывает завершение всех операций ядра или reap zombie.

RuntimeDirectory сохраняется и после Stop: иначе journal мог бы исчезнуть при
оставшейся в ядре блокировке. Права 0700/0600 и root ownership обязательны. Unit
ограничивает capabilities до NET_ADMIN, файловую систему, устройства, namespaces
и core dumps. Реальная установка/обновление unit проверяется отдельно в P24;
эта работа не устанавливает и не включает системный сервис на машине пользователя.

## Остаток P12/P13/P16

Нужны системный клиент и GUI, profile/engine PreparedPlan, worker lifecycle и TUN
обоих ядер, DNS/routes/resolver, cleanup всей сессии, live topology reconciliation
и безопасный LAN/VPN. Полный system-service integration и install/uninstall
остаются отдельными критериями. [План](../PLAN.md),
[evidence текущего среза](../validation/2026-11-10-helper-service.md).

### Additive `system_profile_policy` (RPCv1)

Prepare принимает отдельный mode `system_profile_policy`: обязательные `version=1`,
`mode`, `engine`, `kill_switch`, `server`, `policy`. Legacy `system_profile`
сохраняет пять полей. Новый метод SystemClient — `prepare_profile_policy`;
GUI подключает System через inline-политику (`prepare_inline_policy`).

Необязательное `exclusions` — закрытый объект `{lan: bool, local_vpn: bool}`
(оба по умолчанию `false`, неизвестные поля отвергаются): намерение исключить
LAN и подсети других VPN из захвата TUN. CIDR в запросе нет, префиксы helper
вычисляет сам ([исключения](helper-session-network.md#исключения-lan-и-других-vpn)).
Клиент отправляет поле только при включённом исключении
(`prepare_profile_policy_with_exclusions`, `prepare_inline_policy_with_exclusions`),
поэтому запрос без исключений не меняется. LAN по умолчанию включена (ADR-014),
поэтому поле уходит почти в каждом Prepare. Helper до исключений разбирает запрос
с `deny_unknown_fields` и отвечает `invalid_request`. Корректный запрос клиента
helper того же пакета не отвергает, поэтому клиент считает такой ответ на запрос
с исключениями рассинхроном версий (`ClientError::Outdated`), и desktop
показывает `system_version_mismatch` с советом перезапустить помощник (ADR-017,
O-16). Лимит размера запроса клиент проверяет до RPC, чтобы локальный отказ не
выдавался за ответ helper. `system_profile_fake_dns` принимает
поле, но с исключениями отказывает причиной `policy`; legacy `system_profile`
его не знает (`invalid_request`).

Без Fake DNS и вне пути bundle helper добавляет в конфиг обоих режимов перехват
DNS приложений ядром: порт 53 с входа TUN уходит к встроенным резолверам
`1.1.1.1`/`8.8.8.8` по TCP через прокси (см. [networking](networking.md), §4).

`policy` — закрытый объект: `version=1`, `default_action`, `user_rules`,
`preset_rules`, `lan`, `private_networks`, `private_domains`. Правило — закрытый
объект с обязательными `id`, `enabled`, `action`, `domain`, `domain_suffix`,
`ip_cidr`, `executable_paths`; порядок массивов соответствует domain Policy.
Action — `direct|proxy|block`. Private network: `cidr,vpn,available`; private
suffix: `suffix,vpn,available`. Это плоская wire-форма существующих domain типов,
не native JSON/DSL. Существующие constructors и compiler capability checks
остаются обязательными. Массив вместо объекта, дубликаты и неизвестные поля
отвергаются. Всего не более 128 правил; весь Prepare ограничен 64 KiB и пятью
вложенными контейнерами, включая внешний объект. Selectors array достигает
ровно depth=5; `conditions` дополнительным объектом не передаётся.

Нужность process attribution вычисляется только из enabled правил той policy,
которая передаётся compile_system_policy. Helper-private immutable artifact
сохраняет это требование вместе с sealed config и его digest; повторная проверка
выполняется перед Apply effects. Отсутствие работоспособного механизма приводит
к `Unsupported`, а неизвестный владелец отдельного flow не является доказательством
отсутствия механизма. Права production worker этим протоколом не расширяются.
