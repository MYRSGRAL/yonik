# Авторизация системного network helper

Контракт реализуемого компонента `yonik_linux::helper`; основание —
[границы Linux](platforms.md#2-linux-границы-доверия) и
[план helper](https://github.com/MYRSGRAL/yonik/blob/c454a0d7398529aaf095dc70c6329aa4e3370052/docs/superpowers/plans/2026-11-09-linux-network-helper.md).
Компонент не запускает engine, не применяет сеть и не устанавливает системный сервис.

## Вход и доверие

Доверенный обработчик D-Bus передаёт настоящий входящий `Message`, фиксированное
`NetworkAction`, режим `Prompt` и `Cancellation`. Поле UID из payload не является
источником идентичности. Отправитель определяется по уникальному bus name из
заголовка; UID запрашивается у bus daemon. Header, самостоятельно построенный
внутри процесса, не заменяет сообщение от доверенного D-Bus dispatcher.

`PeerAuthorizer::system` подключается к каноническому system-bus socket
`/run/dbus/system_bus_socket`; session bus и пользовательский адрес из environment
не используются как production fallback. Владелец `org.freedesktop.PolicyKit1`
разрешается до запроса. Его UID должен быть root либо UID проверенного
системного аккаунта `polkitd`. UID аккаунта читается только из фиксированного
`/etc/passwd`: обычный файл root без права записи для группы/остальных,
единственная жёсткая ссылка, открытие NOFOLLOW/NONBLOCK и лимит 1 MiB.
Аккаунт `polkitd` должен быть единственным, иметь уникальный UID в диапазоне
1–999; тот же UID у другого аккаунта отвергается. Если аккаунт отсутствует,
доверенным остаётся только root. Ошибка чтения, нарушенные ограничения либо
неоднозначный аккаунт приводят к отказу. Environment и переданные caller данные
не определяют доверенный UID. Запрос отправляется зафиксированному unique name
проверенного владельца authority.

Доступны только действия `cloud.highpriority.tofu.manage-network` и
`cloud.highpriority.tofu.unlock-network`. Эти legacy-идентификаторы сохранены
при переименовании UI в yonik как совместимый контракт авторизации. Polkit subject — `system-bus-name`
с именем настоящего отправителя. Details пусты: клиент не задаёт shell/path,
сообщение диалога, действие polkit либо чужой subject.

## Ответ и повторная сверка

Raw replies от bus daemon требуют sender `org.freedesktop.DBus`; ответ проверки
требует pinned unique name authority. Совпадения reply serial недостаточно для
решения о разрешении. Размер и тип ответа проверяются до использования полей.
Неизвестная/повреждённая структура, неверный sender, конфликтный результат,
недоступность службы и ошибка протокола не дают разрешения.

После положительного ответа повторно проверяются живой peer/UID и текущий
владелец authority. Исчезновение peer или смена authority отвергает результат.
`PeerIdentity` содержит UID и unique sender для текущего успешного запроса;
это не сохраняемый permission token и не гарантия отсутствия будущего revoke.

Prepare и Apply должны выполнять собственную свежую проверку. Сохранённый
PeerIdentity не позволяет обойти проверки окружения/digest/generation из
PreparedPlan. Не допускается трактовать доступность system bus либо успешный
прошлый запрос как постоянное право на сетевые операции.

## Отмена и ограничения

Одновременно выполняется не более четырёх проверок. До начала проверки
обрабатываются отмена и отсутствие свободного слота. Закрытие источника
Cancellation тоже отменяет операцию.

Непосредственная проверка без интерактивного диалога ограничена пятью секундами;
явно разрешённая доверенным caller интерактивная проверка — 120 секундами.
Подготовительные IPC-вызовы тоже ограничены. Prompt Allow допустим для действия,
инициированного пользователем; Never — значение по умолчанию для проверок без
участия пользователя. Сейчас все production-вызовы polkit (`Prepare*`, `Apply*`,
Stop, Unlock в `helper/service.rs`) инициирует пользователь, и они передают
Allow; фоновых проверок polkit в production нет, Never используют только тесты.
При implicit `yes` (см. [неявные разрешения](#неявные-разрешения)) флаг Allow
диалога не вызывает: он нужен, если администратор потребовал аутентификацию
правилом.

Для отмены генерируется собственный уникальный cancellation ID. Timeout/отмена, ошибка вызова либо чужой/oversized reply
запрашивают CancelCheckAuthorization у того же pinned authority с отдельным
коротким deadline 250 мс. Поздний положительный ответ не становится успехом.
Удалённая отмена при недоступной службе может остаться неподтверждённой; это
не разрешает локальному caller выполнять эффект.

Входящая body ограничена 64 KiB, ответы проверок — 4096 байт. Это пределы
данного RPC-компонента после получения Message библиотекой D-Bus, не заявление
о предотвращении всех транспортных аллокаций или лимит количества профилей.
Ошибки представлены enum без raw D-Bus error strings. Polkit details и temporary
authorization IDs не возвращаются и не записываются в логи.

## Неявные разрешения

Пакет устанавливает `packaging/polkit/cloud.highpriority.yonik.policy`
в `/usr/share/polkit-1/actions/`. Implicit defaults обоих действий:

| Действие | Операции helper | `allow_any` | `allow_inactive` | `allow_active` |
| --- | --- | --- | --- | --- |
| `cloud.highpriority.tofu.manage-network` | `Prepare*`, `Apply*`, `Stop` | `no` | `no` | `yes` |
| `cloud.highpriority.tofu.unlock-network` | `Unlock` | `no` | `no` | `yes` |

Пользователь активной локальной сессии (logind/elogind видит её активной на
seat) подключает, останавливает и снимает блокировку без пароля. SSH и другие
удалённые сессии, неактивная сессия при быстром переключении пользователей и
OpenRC/runit без elogind получают отказ без диалога. Процесс без собственной
logind-сессии (cron без `pam_systemd`, например на Debian/Ubuntu, сервисы и
таймеры `systemd --user`, rootless-контейнеры, flatpak с доступом к system bus)
polkit относит к графической сессии того же UID: при неудаче `sd_pid_get_session`
он берёт `sd_uid_get_display`. Пока эта сессия активна, такой процесс получает
`allow_active=yes` без пароля. Действия остаются
раздельными, а helper по-прежнему выполняет свежую проверку polkit на каждом
мутирующем вызове: правило администратора начинает действовать со следующего
вызова. Контракт закреплён тестом `tools/tests/test_polkit_policy.py`.

Почему `yes`, а не `auth_admin`. С `auth_admin` один цикл Connect → Stop →
Unlock давал до четырёх диалогов (Prepare, Apply, Stop, Unlock): `auth_admin`
не сохраняет авторизацию. GUI всегда включает kill switch, поэтому вернуть
интернет после Stop можно только через Unlock: «Отключить» и выход отправляют
Stop и Unlock подряд ([ADR-018](decisions.md#adr-018-отключить-и-выход-снимают-блокировку-сети)),
и пароль на unlock-network запрашивался бы при каждом отключении. Ориентир — NetworkManager: его
`network-control` и `settings.modify.own` разрешены активной сессии без пароля.
Yonik строже по `allow_inactive` и `allow_any`.

### Модель угроз

Структура helper защищает без пароля:

- UID берётся из credentials bus daemon, а не из payload.
- Владелец сессии закреплён по UID: другой пользователь получает Busy и не
  может остановить или разблокировать чужую сессию.
- Kill switch нельзя понизить через manage-network: новая сессия с другим
  kill switch при сохранённом recovery получает Conflict, Stop сохраняет
  блокировку. Снять её можно только через Unlock (unlock-network).
- IPC типизирован: клиент не передаёт пути, argv, unit, policy JSON или
  произвольные CIDR; ядро выбирается из доверенного реестра.
- Prepared handle одноразовый, имеет TTL и привязан к UID и sender.

Не защищено: вредоносный код с правами пользователя активной сессии может без
пароля подключить VPN к своему серверу (и так увидеть трафик и адрес) или снять
блокировку. Сюда же относятся фоновые задачи этого пользователя вне
logind-сессии (cron, `systemd --user`, контейнеры): polkit считает их частью
активной графической сессии. Это тот же класс риска, что у NetworkManager.
Пароль на Unlock этого не меняет, потому что Connect к чужому серверу уже
разрешён. Закрыть класс целиком можно только паролем на оба действия через
[правило `rules.d`](#ужесточение-администратором): тогда фоновый вызов
приводит к диалогу в графической сессии, а не проходит молча.

### Ужесточение администратором

Правила `/etc/polkit-1/rules.d/` проверяются раньше implicit defaults и
переживают обновление пакета. Пример: вернуть пароль администратора с
сохранением на 5 минут и разрешить действия только группе `yonik`:

```js
// /etc/polkit-1/rules.d/50-yonik-require-admin.rules
polkit.addRule(function(action, subject) {
    if (action.id !== "cloud.highpriority.tofu.manage-network" &&
        action.id !== "cloud.highpriority.tofu.unlock-network") {
        return polkit.Result.NOT_HANDLED;
    }
    if (!subject.local || !subject.active || !subject.isInGroup("yonik")) {
        return polkit.Result.NO;
    }
    return polkit.Result.AUTH_ADMIN_KEEP;
});
```

Условие `subject.local && subject.active` процесс вне logind-сессии не
отсекает (см. [неявные разрешения](#неявные-разрешения)), его отсекает только
требование пароля.

Пакет такое правило не устанавливает. `AUTH_ADMIN_KEEP` вместо `AUTH_ADMIN`
нужен потому, что Connect выполняет Prepare и Apply в пределах общего
30-секундного deadline клиента: два диалога подряд могут его не уложить.
Чтобы требовать пароль только на снятие блокировки, оставьте в условии одно
действие `unlock-network`.

Ручная проверка после установки:
`pkaction --verbose --action-id cloud.highpriority.tofu.manage-network`
показывает `implicit active: yes`, а Connect → Stop → Unlock в графической
сессии проходит без диалога. Тот же пользователь по SSH получает отказ.

## Приёмка компонента

Тесты выполняются на отдельном dbus-daemon и fake authority. Host system bus,
polkit пользователя, диалоги и сеть не затрагиваются. Нужны реальные round trips
allow/deny/challenge, фиксированные subject/action/flags, исчезновение peer,
смена/недоверенный владелец authority, malformed/oversized/forged reply,
отмена/timeout/поздний allow, уникальные cancellation IDs и независимость
параллельных проверок. Тестовый constructor/config не экспортируется в production API.

Основные первичные источники: установленный официальный polkit manual
`/usr/share/gtk-doc/html/polkit-1/eggdbus-interface-org.freedesktop.PolicyKit1.Authority.html`,
[публичный контракт polkit](https://www.freedesktop.org/software/polkit/docs/latest/eggdbus-interface-org.freedesktop.PolicyKit1.Authority.html),
[D-Bus specification](https://dbus.freedesktop.org/doc/dbus-specification.html)
и исходники закреплённого zbus4.4.0. Сам компонент не заменяет изолированную
приёмку сервиса/политик установки и полного NetworkHost.

Доверие к установленным исполняемым файлам описано отдельно в
[контракте системного реестра](helper-trusted-registry.md). Оно не заменяет
проверку polkit и не разрешает сетевой эффект само по себе.

Связь с одноразовыми artifacts и повторной авторизацией описана в
[контракте Prepare/claim](helper-prepared-requests.md).
