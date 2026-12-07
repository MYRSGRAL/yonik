# Типизированный профиль и сетевой план сессии

Продолжение [плана интеграции](https://github.com/MYRSGRAL/yonik/blob/c454a0d7398529aaf095dc70c6329aa4e3370052/docs/superpowers/plans/2026-11-10-system-session-integration.md).
Этот срез готовит вход и сетевую часть SystemSessionHost. Авторизованный
session host, его IPC и GUI описаны в [helper-service](helper-service.md).
Capability `system_tun` осталась legacy-флагом standalone helper: под systemd
она `false`, но клиент не использует её как условие для политики без
атрибуции — допустимость Prepare решает helper.

## ServerIntent

`yonik_import::ServerIntent` переносит только известные поля сервера. Закрытый
контракт содержит protocol/host/port/credentials/transport/security/options.
Нет путей, argv/env, unit, raw URI или готовой конфигурации ядра. Все шесть
протоколов импорта представлены явно; неизвестные/неподдержанные параметры
отклоняются, а не теряются при преобразовании. Проверка конкретным compiler
и config-check закреплённого ядра остаётся обязательной.

Единственная JSON-точка входа — `parse_json`: до выделения DTO проверяются
64 KiB входа и глубина до пяти контейнеров. Общего Deserialize у публичного
типа нет; compile-fail doc-test закрепляет запрет обхода этой границы.
Приватные DTO запрещают неизвестные, повторные и отсутствующие поля.
Строки ограничены, ALPN содержит не более 16 элементов. Ошибки категориальные,
Debug скрывает данные. Сериализация явно содержит credentials и разрешена
только для защищённого канала; это не диагностический export.

`from_server` не читает файлы и не делает DNS-запросы. `into_server` восстанавливает
core-поля для compiler, оставляя source пустым: исходный URI/JSON и пользовательские
названия продолжают храниться в существующем repository, а не в helper DTO.
Hostname допустим в DTO; его безопасное bootstrap-разрешение решает host.

## SessionNetworkPlan

`helper::SessionNetworkPlan` не десериализуется. Helper выбирает CSPRNG name ID,
table, socket mark, RPDB priority и адреса двух семей; проверяет пересечения с
представленной topology. План связывает `compiler_tun()` с теми же дескрипторами,
которые передаются production TunExecutor и durable Journal.

Journal IDs сессии — 16…22: TUN, IPv4/IPv6 адреса, два default route в собственной
таблице, два inverted-mark capture rule. Дальше окна throw-маршрутов (23…86),
правил резолвера (87…102, только Fake DNS) и исключений LAN DNS (103…136, только
без Fake DNS, см. ниже). Окна, занятые одновременно, вместе с public policy
укладываются в 128 записей журнала (проверка при сборке).
ID 1 оставлен действующей public policy.
Чужой PublicBlock record внутри session-окна отклоняется до эффектов.

Порядок методов:

1. Host проверяет авторизацию, generation/context и свежую внешнюю topology.
2. `configure` создаёт TUN, настройки link, адреса и маршруты, без RPDB capture.
3. Host готовит nft-защиту и подтверждает transport escape с правильным worker UID.
   Direct-правила политики добавляют прямой выход worker: точечный `BoundDirect`
   или публичный `PublicDirect` через шлюз по умолчанию с закрытыми LAN,
   приватными сетями, WireGuard и DNS/DoT
   ([правила и цена модели](helper-public-block.md#прямой-выход-worker-direct)).
4. `capture` устанавливает правила обеих семей. Подтверждены должны быть все
   семь точных записей; старый Confirmed с pending reconciliation не принимается.
5. Host запускает worker и отдельно проверяет cgroup, endpoint, readiness и DNS.
6. После подтверждённого завершения worker tree host вызывает
   `cleanup_after_worker`: RPDB → routes → addresses → TUN. Публичную блокировку
   этот метод не снимает; решение зависит от kill switch и авторизации Unlock.

Ошибки/отмена оставляют durable частичный journal. Повторный configure не
выдаётся за recovery; host обязан выполнить явную сверку/очистку. Существование
плана или успешный capture не означает Applied/Connected.

## Исключения LAN и других VPN

Реализация [ADR-015](decisions.md#adr-015-исключения-lan-и-других-vpn-в-helper)
(FR-13, FR-14). Клиент передаёт в `system_profile_policy` только намерение
`exclusions { lan, local_vpn }` ([протокол](helper-service.md#additive-system_profile_policy-rpcv1)).
Префиксы helper берёт из своего baseline Prepare, CIDR от клиента не принимаются:
иначе непривилегированный клиент вывел бы трафик из-под kill switch.

Исключения есть только в основном пути без Fake DNS и без атрибуции приложений.
С Fake DNS, атрибуцией или bundle запрос с исключениями отклоняется причиной
`policy` до любых эффектов.

Выбор префиксов (`session_exclusions.rs`):

- **Подсети других VPN** (`local_vpn`): однозначные маршруты основной таблицы
  через UP-линки WireGuard и tun, кроме собственных `tofu*`
  (`network::local_vpn_split_routes`). Маршруты `/0` и `/1` — маршрут по
  умолчанию полного туннеля, а не подсеть, они не исключаются; link-local
  (`fe80::/10`, `169.254/16`) тоже. Префикс через два разных VPN неоднозначен и не
  исключается. Отказ `local_exclusion_too_broad`: подсеть внутри RFC 1918,
  CGNAT `100.64/10` или ULA `fc00::/7` шире IPv4 /8 или IPv6 /16, любая другая
  (с публичными адресами) шире IPv4 /16 или IPv6 /32. Маршруты другого VPN может
  поднять и пользователь через NetworkManager, поэтому широкий публичный
  префикс выводил бы из туннеля заметную часть интернета. Пересечение с адресами собственного TUN,
  fake-пулами, адресом прокси или DNS-сервером bootstrap —
  `local_exclusion_overlap`; больше 32 префиксов — `local_exclusion_limit`.
- **LAN** (`lan`): on-link маршруты ядра основной таблицы без шлюза через
  физические линки (`on_link_lan_routes`, тот же предикат, что
  `compile_protection` с LAN: UP, Ethernet-заголовок, не tun/wireguard, не порт
  моста или bond с `master`). Маршруты без carrier (`linkdown`, например пустой
  `docker0`) не берутся. Сеть должна целиком лежать в RFC 1918,
  `169.254/16`, `fc00::/7` или `fe80::/10`; публичная или слишком широкая
  on-link сеть (`0.0.0.0/1` от DHCP-маски `128.0.0.0`, `95.0.0.0/22` IPoE,
  `2000::/3` из rogue RA) молча остаётся в туннеле (TunnelCrack LocalNet).
  Глобальный IPv6 `/64` домашней сети поэтому тоже идёт через туннель.
  Link-local IPv6 есть на каждом линке, включая veth контейнеров, и
  учитывается только на линке с другой LAN-сетью, поэтому контейнеры не
  расходуют лимиты. Пересечения с прокси и bootstrap для
  LAN не проверяются (ADR-015). Больше 16 различных префиксов или 32 пар
  «префикс, линк» — `local_exclusion_limit`.

Что делает сессия:

1. **Throw-маршруты** всех исключённых префиксов в таблице TUN
   (`with_throw_routes`, journal IDs 23…86). Исключённый трафик продолжает RPDB
   после правила захвата и идёт по основной таблице.
2. **DNS к LAN остаётся в туннеле.** Для каждого префикса LAN, кроме
   link-local IPv6, два правила RPDB (UDP и TCP, порт 53):
   `to <prefix> fwmark 0/<mark worker> ipproto <P> dport 53 lookup <таблица LAN DNS>`.
   Таблица LAN DNS содержит только маршруты по умолчанию в TUN, без throw.
   Правила стоят ниже окна правил резолвера (priority захвата − 17 и ниже);
   journal IDs: маршруты таблицы 103…104, правила 105…136. Инверсия FIB-правила
   относится ко всем селекторам сразу, поэтому вместо `not fwmark` используется
   маска: сокеты worker (любой бит его метки) правило не затрагивают и не
   зацикливаются в собственный TUN. Сокет, привязанный к линку (systemd-resolved,
   link-local сервер), таблицу TUN не выбирает; его DNS к LAN закрыт в nftables.
3. **nftables сессии** (`session_block_policy`):
   подсеть VPN — `PrivateRoute::bound(prefix, ifindex, ifname)`: accept только
   через интерфейс этого VPN, затем drop. LAN — `LanException(prefix, ifindex)`
   на каждый линк префикса и группы mDNS (`224.0.0.251`, `ff02::fb`) на тех же
   линках; next hop пакета обязан лежать в том же префиксе (on-link), так что
   старая LAN после смены сети на том же линке не уходит через чужой шлюз. Перед разрешениями LAN — drop TCP/UDP 53 и 853 с любым выходом, кроме
   TUN ([порядок исключений](helper-public-block.md)). Prepare собирает ту же
   политику пробно: превышение общего лимита 128 даёт `local_exclusion_limit`,
   пересечение транспорта с подсетью VPN — `local_exclusion_overlap`, а не сбой
   Apply.
4. В политику ядра прокси префиксы не попадают; `PublicDirect` по-прежнему
   запрещает worker приватные диапазоны.

Порядок Apply не меняется: `configure` (TUN, адреса, маршруты, throw, таблица
LAN DNS), публичная блокировка сессии, `capture` (правила резолвера, правила LAN
DNS, правила захвата), worker. `cleanup_after_worker` снимает правила раньше
маршрутов их таблиц: правила резолвера и LAN DNS → захват → throw → таблица
LAN DNS → маршруты и адреса TUN → TUN. Аварийная очистка по журналу
(`cleanup_records`) знает те же окна ID; чужая запись в окне оставляет журнал и
блокировку целыми.

Ограничения v1:

- смена сети во время сессии (VPN упал, переподключился с новым ifindex, новая
  LAN) обрабатывается существующей сверкой fail-closed: при падении VPN трафик к
  его подсети идёт по основной таблице и сбрасывается nftables, а не уходит в
  прокси или провайдеру; живого обновления исключений нет;
- транспорт самого WireGuard (UDP к его endpoint) не исключается: пакеты без
  метки идут в TUN и через прокси-ядро (WG поверх прокси, лишний хоп); ядерный
  сокет WireGuard по UID не отличить;
- учитываются только VPN, поднятые до подключения, и только маршруты основной
  таблицы. Tailscale (таблица 52, правила 5210–5270 раньше нашего захвата) вне
  v1: его трафик, вероятно, режет kill switch;
- DNS к серверам внутри исключённой подсети VPN туннель не захватывает:
  внутренние зоны VPN работают, если резолвер хоста сам направляет их на сервер
  VPN; имена роутера (`*.lan`) во время подключения не разрешаются (ADR-012);
- DoT (853) к адресам LAN закрыт, а не туннелируется (ADR-015).

Проверки: юнит-тесты выбора и отказов (`session_exclusions_tests.rs`), плана
(`session_network/tests.rs`), wire-формы и сверки правила LAN DNS
(`tun_write.rs`, `tun_rule_tests.rs`); namespace-смоук `local-exclusions`
(`tools/managed_network_smoke.py`, CI) — throw, DNS к LAN в TUN, mark worker,
LAN и VPN открыты, DNS мимо TUN закрыт, падение VPN сбрасывает трафик, очистка;
VM-тест `local_exclusions_resume_cleanup_after_reopen` — очистка по журналу после
переоткрытия.

## Собственные изменения и внешняя topology

`session_external_topology` — чистая проекция actual RTNETLINK snapshot. Она
проверяет namespace/alias/имя/MTU/link shape, подтверждённые addresses/routes/RPDB,
исключает только их и узко проверенные kernel derivatives. Чужие адреса, маршруты,
правила, nexthops, multipath и child/master references не скрываются. Нет удаления
по одному имени или фильтрации всех маршрутов таблицы без проверки.

`verify_external` требует точный состав семи ресурсов и сравнивает проекцию с
исходным snapshot. Порядок внешних записей сохранён; даже безвредная перестановка
может потребовать повторной подготовки. Нельзя просто присвоить новый NetworkStamp
после эффектов и объявить все изменения своими.

Граница: собственные per-link AF_SPEC devconf/token и TXQLEN/GSO/GRO/TSO metadata
проверяются по ABI-форме, а не по первоначальным значениям. Для полного binding
host должен отдельно закрепить собственный link contract; проекция не заменяет
эту проверку, resolver/manager context, event-loss detection или live reconcile.

Приёмка среза: [evidence](../validation/2026-11-10-session-plan.md).
