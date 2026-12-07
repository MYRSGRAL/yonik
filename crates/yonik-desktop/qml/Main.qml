pragma ComponentBehavior: Bound

import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Dialogs
import cloud.highpriority.yonik

ApplicationWindow {
    readonly property var backendForDiagnostics: backend
    id: window

    width: 420
    height: 760
    minimumWidth: 380
    minimumHeight: 600
    visible: true
    title: "yonik · " + (state.build_id || "local")
    objectName: "yonikWindow"
    color: "#100e14"
    palette.window: "#100e14"
    palette.windowText: "#f7f2fc"
    palette.text: "#f7f2fc"
    palette.buttonText: "#f7f2fc"
    palette.highlight: "#c4a5f3"
    palette.base: "#1a1720"
    palette.button: "#1a1720"
    palette.mid: "#36303f"
    palette.alternateBase: "#211b2b"
    palette.light: "#50435e"
    palette.dark: "#100e14"
    palette.placeholderText: "#9ba1ab"
    palette.highlightedText: "#100e14"
    font.family: bodyFont.status === FontLoader.Ready ? bodyFont.name : "Noto Sans"
    font.pixelSize: 14
    FontLoader { id: bodyFont; source: "qrc:/fonts/Onest.ttf" }
    FontLoader { id: displayFont; source: "qrc:/fonts/Unbounded.ttf" }
    readonly property color surface: "#1a1720"
    readonly property color mint: "#85e6bd"
    readonly property color warning: "#ffc480"
    readonly property color selectedSurface: "#2b203b"
    readonly property color line: "#36303f"
    readonly property bool editable: state.ready && !state.busy && !state.system_busy && !state.can_stop && !state.closed
    // Stop явного отключения уже идёт (backend: `Stopping` при `system_busy`):
    // повторное «Отключить» не предлагается (user-flow-11).
    readonly property bool disconnecting: state.can_stop && state.system_busy && state.status === "Stopping"
    readonly property string actionText: disconnecting ? tr("Отключение…", "Stopping…")
        : state.can_stop
        ? (state.status === "Preparing" ? tr("Отменить подключение", "Cancel connection") : tr("Отключить", "Disconnect"))
        : tr("Подключить", "Connect")
    property string language: "ru"
    property int page: 0
    property int settingsOrigin: 0
    property string settingsSection: ""
    property double maintenanceRequestSequence: 0
    property bool reducedMotion: false
    property var desiredProfileKind: null
    property var desiredProfilePage: null
    property var desiredProfileId: null
    property var desiredSourceId: null
    // Строка каталога "xray" выбирается как полный профиль либо как сервер-кандидат.
    function catalogKind(kind) { return kind === "xray_servers" ? "xray" : kind }
    readonly property bool fullProfileSelected: catalogKind(state.selected_kind) === "xray"
    // Обновление подписки удалило выбранный сервер: причина вместо общего приглашения выбрать.
    readonly property bool selectionRemoved: !!state.connect_blocker && state.connect_blocker.code === "profile_removed"
    readonly property bool selectionConfirmed: (desiredProfileId === null || state.selected_profile === desiredProfileId && catalogKind(state.selected_kind) === desiredProfileKind && state.selected_catalog_page === desiredProfilePage)
        && (desiredSourceId === null || state.source_id === desiredSourceId)
    property bool subscriptionImport: false
    property var subscriptionImportPreviousSource: null
    // Один автоматический approve_refresh на каждый появившийся отчёт импорта.
    property bool importAutoConfirmed: false
    property bool importResultPending: false
    // Автоматическое сохранение не удалось, отчёт ещё в памяти backend.
    readonly property bool importFailed: !!state.pending && !state.busy && importAutoConfirmed && !importResultPending
    property int importedCount: 0
    property int skippedImportCount: 0
    property string importRejectReason: ""
    property string importNotice: ""
    property bool importHasWarnings: false
    property bool localImportActive: false
    property bool localImportObserved: false
    // Отчёт в памяти backend получен из локального текста или файла, а не из подписки.
    property bool localImportSaving: false
    property double localBackupRequestId: 0
    // Резервная копия запрошена из строки ошибки сохранения и должна повторить его.
    property bool importBackupRetry: false
    readonly property var localBackupAck: !!state.maintenance_ack && localBackupRequestId > 0
        && state.maintenance_ack.request_id === localBackupRequestId ? state.maintenance_ack : null
    property string commandContext: "connection"
    readonly property string connectionError: state.connection_error || (!state.ready ? state.error || "" : "")
    readonly property string sourceError: state.source_error || ""
    readonly property bool sourceLoading: state.busy && state.refresh_source_id !== undefined && state.refresh_source_id !== null
    function sourceFeedbackText() {
        if (sourceError) return errorText(sourceError)
        if (state.pending) return importFailed ? tr("Профили не сохранены", "Profiles not saved")
                                               : tr("Сохранение профилей…", "Saving profiles…")
        if (sourceLoading) return tr("Загрузка подписки…", "Loading subscription…")
        return importNotice
    }
    property bool searchQueued: false
    readonly property var sourceNameCounts: {
        const counts = Object.create(null)
        for (const source of state.sources) counts[source.name] = (counts[source.name] || 0) + 1
        return counts
    }
    function subscriptionName(source) {
        return sourceNameCounts[source.name] > 1
            ? source.name + " · #" + source.id : source.name
    }
    function openAdd(localNetwork = false) {
        addDialog.localNetwork = localNetwork
        addDialog.open()
    }
    function showImportResult(saved, skipped) {
        importHasWarnings = skipped > 0 || saved === 0
        if (saved === 0) {
            // Ошибка остаётся видимой до следующего импорта, а не исчезает по таймеру.
            importNoticeTimer.stop()
            importNotice = (importRejectReason ? tr("Подходящих профилей нет: ", "No compatible profiles: ") + importRejectReason
                                               : tr("Подходящих профилей нет", "No compatible profiles"))
                + tr(". Ничего не сохранено.", ". Nothing was saved.")
            return
        }
        importNotice = skipped > 0 ? tr("Добавлено %1, пропущено %2", "Added %1, skipped %2").arg(saved).arg(skipped)
                                   : tr("Добавлено %1", "Added %1").arg(saved)
        importNoticeTimer.restart()
    }
    // Первое локальное сохранение требует свежую резервную копию; после неё сохранение
    // повторяется один раз автоматически, чтобы не просить второе подтверждение.
    onLocalBackupAckChanged: {
        if (!importBackupRetry || !localBackupAck) return
        if (localBackupAck.phase === "failed") importBackupRetry = false
        if (localBackupAck.phase !== "complete" || !state.pending || state.busy || !state.ready || !localImportSaving) return
        importBackupRetry = false
        // После разбора всего snapshot: иначе старая source_error сбросит итог повтора.
        Qt.callLater(retryImport)
    }
    function retryImport() {
        if (!state.pending || state.busy) return
        importResultPending = true
        importedCount = state.pending.accepted
        skippedImportCount = state.pending.rejected
        send({command: "approve_refresh"})
    }
    function submitLocalImport(command) {
        desiredSourceId = null
        desiredProfileId = null
        subscriptionImport = false
        searchDelay.stop()
        searchQueued = false
        page = 1
        localImportSaving = true
        localImportActive = true
        localImportObserved = false
        send(command)
        configImportDialog.close()
    }
    function selectSource(id) {
        desiredSourceId = id
        desiredProfileId = null
        send({command: "select_source", id: id})
    }
    function selectProfile(id, kind) {
        desiredProfileId = id
        desiredProfileKind = kind
        desiredProfilePage = state.catalog_page
        send({command: "select_catalog", kind: kind, id: id, page: state.catalog_page})
    }
    function openSettings() {
        settingsOrigin = page
        settingsSection = ""
        page = 2
    }
    // Переход с главного экрана к разделу, где устраняется причина недоступности
    // Connect. Раздел приходит из backend (connect_blocker.target).
    property int routingTabRequest: -1
    property double routingRuleRequest: 0
    // «Свои правила» свёрнуты по умолчанию; переход к причине в правилах их раскрывает.
    property bool routingAdvancedRequest: false
    onSettingsSectionChanged: if (settingsSection !== "routing") routingRuleRequest = 0
    function openRouting() {
        settingsOrigin = page
        page = 2
        settingsSection = "routing"
    }
    function openBlockerTarget(blocker) {
        if (!blocker || !blocker.target) return
        if (blocker.target === "servers") { page = 1; return }
        routingRuleRequest = blocker.rule_id || 0
        // Встроенный список RU Direct переключается в простом выборе, правила — в «Свои правила».
        routingAdvancedRequest = blocker.target === "routing_rules"
        routingTabRequest = blocker.target === "routing_rules" ? 0 : -1
        openRouting()
    }
    function blockerText(blocker) {
        return errorText(blocker.code) + (blocker.rule_id ? tr(" Правило #%1.", " Rule #%1.").arg(blocker.rule_id) : "")
    }
    function blockerActionText(target) {
        return target === "servers" ? tr("Открыть серверы", "Open servers")
            : tr("Открыть маршрутизацию", "Open routing")
    }
    function back() {
        if (page === 2 && settingsSection !== "") settingsSection = ""
        else if (page === 2) page = settingsOrigin
        else if (page === 1) page = 0
    }
    property string parseError: ""
    property var state: ({ready: false, busy: true, error: null, pending: null,
        sources: [], sources_total: 0, sources_offset: 0, source_id: null, profiles: [], total: 0, offset: 0,
        revision: 0, status: "Disconnected", display_status: "initializing", selected_profile: null,
        tcp_busy: false, tcp_name: null, tcp_result: null,
        tcp_invalidated: false, network_observed: false,
        network_routes: false, network_resolver: false, network_manager: false,
        selected_name: "", engine: "xray", active_name: "", active_engine: "", can_connect: false, can_stop: false})
    readonly property color ink: "#f7f2fc"
    readonly property color muted: "#b5adbf"
    readonly property color accent: "#c4a5f3"

    function tr(ru, en) { return language === "ru" ? ru : en }
    function send(command) {
        const sourceCommands = ["import_text", "import_file", "cancel_local_import", "import_source", "refresh", "cancel_refresh", "rename_source", "delete_source", "set_source_hwid", "select_source", "source_page", "approve_refresh", "discard_refresh", "query", "select_profile", "select_catalog", "catalog_favorite"]
        commandContext = sourceCommands.indexOf(command.command) >= 0 ? "source" : "connection"
        // Итог прошлого импорта не должен выглядеть результатом нового.
        if (["import_text", "import_file", "import_source", "refresh", "set_source_hwid"].indexOf(command.command) >= 0) importNotice = ""
        // Ручное подключение или отключение отменяет незавершённое «Переподключиться».
        // Прошлый отказ переподключения тоже снимается: он больше не о текущей сессии.
        if (command.command === "stop" || command.command === "connect") {
            routingReconnectPending = false
            if (routingCommand === "routing_apply" && !routingPending) routingFeedback = null
        }
        if (!state.closed) backend.dispatch(JSON.stringify(command))
    }
    // Общий для всех жизней routing Loader; ID используется только для correlation.
    property double catalogRequestSequence: 0
    function nextCatalogRequestId() {
        if (!Number.isSafeInteger(catalogRequestSequence) || catalogRequestSequence < 0 || catalogRequestSequence >= Number.MAX_SAFE_INTEGER) return 0
        catalogRequestSequence += 1
        return catalogRequestSequence
    }
    // Полный профиль Xray задаёт маршрутизацию сам (ADR-014).
    readonly property bool profileRouting: state.selected_kind === "xray"
    function routingSummary() {
        if (profileRouting) return tr("Маршрутизация: задана профилем", "Routing: set by profile")
        if (state.routing_mode === "all") return tr("Маршрутизация: Всё через VPN", "Routing: Everything through VPN")
        return state.routing_ru_direct === true ? tr("Маршрутизация: По правилам · РФ напрямую", "Routing: Rule-based · Russia direct")
            : tr("Маршрутизация: По правилам", "Routing: Rule-based")
    }
    // Описание «По правилам» следует фактическому выбору: RU Direct и «Остальной трафик».
    function routingRulesDescription() {
        const rest = state.routing ? state.routing.default_action : "proxy"
        return (state.routing_ru_direct === true ? tr("Российские сайты — напрямую. ", "Russian sites go direct. ") : "")
            + (rest === "direct" ? tr("Остальной трафик — напрямую.", "Other traffic goes direct.")
                : rest === "block" ? tr("Остальной трафик блокируется.", "Other traffic is blocked.")
                : tr("Остальной трафик — через VPN.", "Other traffic goes through VPN."))
            + tr(" Свои правила тоже действуют.", " Custom rules apply too.")
    }
    // Простой выбор отправляет полное желаемое состояние одной командой с CAS.
    function sendRoutingSimple(changes) {
        return sendRouting(Object.assign({command: "routing_simple", mode: state.routing_mode === "all" ? "all" : "rules",
            lan: state.routing_lan_direct === true, ru_direct: state.routing_ru_direct === true,
            local_vpn: state.routing_local_vpn_direct === true}, changes))
    }
    // Сессия исполняет не ту политику, что задаёт черновик: изменения ждут
    // переподключения. Правка, не меняющая действующую политику, его не требует.
    readonly property bool routingReconnectNeeded: state.can_stop === true && state.routing_reconnect_needed === true
    // Отказ «Переподключиться» виден и после отключения, до следующей команды.
    readonly property bool routingReconnectFailed: routingCommand === "routing_apply" && !routingPending
        && !!(routingFeedback && routingFeedback.error)
    // «Переподключиться»: `stop` с `reconnect: true` (Stop без Unlock), затем
    // routing_apply с проверкой текущей ревизии и выбора. Блокировка kill switch
    // держится до новой сессии: окна, когда трафик идёт мимо VPN, нет (ADR-018).
    property bool routingReconnectPending: false
    function reconnectRouting() {
        // Причину отказа новой сессии backend называет до Stop: сессию, которую
        // нельзя восстановить с текущим черновиком, кнопка не разрывает.
        if (routingReconnectPending || !routingReconnectNeeded || state.reconnect_blocker || state.system_busy || routingPending || state.closed) return
        // Флаг ставится до dispatch: синхронный отказ передачи успевает его снять.
        routingReconnectPending = true
        commandContext = "connection"
        backend.dispatch(JSON.stringify({command: "stop", reconnect: true}))
    }
    function continueReconnect(next) {
        if (!routingReconnectPending) return
        if (next.connection_error) { routingReconnectPending = false; return }
        if (next.can_stop || next.system_busy || next.busy) return
        routingReconnectPending = false
        // Причина, появившаяся уже после Stop, не теряется молча: routing_apply
        // вернёт её в routing_ack, а без выбора сервера её берём из снимка.
        if (typeof next.selected_profile !== "number" || typeof next.source_generation !== "number") {
            routingCommand = "routing_apply"
            routingFeedback = {error: next.connect_blocker ? next.connect_blocker.code : "profile_required"}
            return
        }
        sendRouting({command: "routing_apply", source_generation: next.source_generation, snapshot_revision: next.revision, selected_profile_id: next.selected_profile})
    }
    property string routingCommand: ""
    property bool routingPending: false
    property double routingRequestId: 0
    property double routingExpectedSavedId: 0
    property var routingFeedback: null
    function completeRouting(ack) {
        if (!routingPending || !ack || ack.request_id !== routingRequestId) return
        if (!ack.error && routingExpectedSavedId && ack.saved_id !== routingExpectedSavedId)
            ack = {request_id: ack.request_id, error: "routing_ack_identity", saved_id: null}
        routingFeedback = ack
        routingPending = false
    }
    function sendRouting(command) {
        if (routingPending || state.closed) return 0
        routingRequestId += 1
        command.request_id = routingRequestId
        if (command.expected_revision === undefined) command.expected_revision = state.routing_revision
        routingExpectedSavedId = command.command === "edit_routing" ? command.rule.id : 0
        routingFeedback = null
        routingPending = true
        routingCommand = command.command
        commandContext = "routing"
        backend.dispatch(JSON.stringify(command))
        return routingRequestId
    }
    function query(offset) {
        if (!state.ready || state.source_id === null) { searchQueued = false; return }
        if (state.busy || state.pending) { searchQueued = true; return }
        searchQueued = false
        send({command: "query", search: search.text, favorites_only: false, offset: offset})
    }
    property int startupSequence: 0
    property string startupPending: ""
    function saveStartup(autostart, autoconnect) {
        if (startupPending || !state.ready || !state.startup || startupSequence >= 2147483647) return
        startupSequence += 1
        startupPending = String(startupSequence)
        const command = Object.create(null)
        command.command = "startup_preferences_set"
        command.request_id = startupPending
        command.expected_revision = state.startup.revision
        command.autostart_into_tray = autostart
        command.autoconnect = autoconnect
        send(command)
    }
    // Причина, по которой автоподключение при запуске не выполнено; видна на
    // главном экране до первого успешного подключения.
    readonly property string startupBlockedReason: state.startup && state.startup.blocked_reason
        && state.startup.blocked_reason !== "cancelled" ? state.startup.blocked_reason : ""
    function readSnapshot() {
        try {
            const raw = backend.snapshot_json
            if (!raw || raw.length > 4194304) return
            const next = JSON.parse(raw)
            if (next && Object.keys(next).length === 0) return
            if (next && typeof next.error === "string" && !Array.isArray(next.sources) && !Array.isArray(next.profiles)) {
                if (commandContext === "routing") completeRouting({request_id: routingRequestId, error: next.error, saved_id: null})
                routingReconnectPending = false
                const update = commandContext === "source" ? {error: next.error, source_error: next.error} : {error: next.error, connection_error: next.error}
                if (next.maintenance_ack && typeof next.maintenance_ack === "object") update.maintenance_ack = next.maintenance_ack
                if (next.logs && typeof next.logs === "object" && !Array.isArray(next.logs) && typeof next.logs.request_id === "string") update.logs = next.logs
                if (next.startup) update.startup = next.startup
                if (next.startup && next.startup.request_id === startupPending && next.startup.save !== "pending") startupPending = ""
                state = Object.assign({}, state, update)
                if (commandContext === "source") {
                    subscriptionImport = false
                    // Отчёт остаётся в памяти backend; повтор или отмена доступны кнопками рядом с ошибкой.
                    importResultPending = false
                    importedCount = 0
                    skippedImportCount = 0
                }
                parseError = ""
                return
            }
            if (!next || !Array.isArray(next.sources) || !Array.isArray(next.profiles)) {
                parseError = tr("Не удалось прочитать состояние приложения.", "Could not read application state.")
                return
            }
            if (next.source_id !== state.source_id) {
                search.text = typeof next.search === "string" ? next.search : ""
                searchQueued = false
                searchDelay.stop()
            }
            if (desiredSourceId === next.source_id) desiredSourceId = null
            if (desiredProfileId !== null && desiredProfileId === next.selected_profile
                    && desiredProfileKind === catalogKind(next.selected_kind) && desiredProfilePage === next.selected_catalog_page) {
                if (page === 1) page = 0
                desiredProfileId = null
            }
            if (next.language) language = next.language
            // Выход не состоялся (сбой Stop — quit_failed, сбой Unlock —
            // network_unlock_failed): причина и последствия повторного выхода —
            // на главном экране, а выход мог прийти из Настроек или закрытием
            // окна на любой странице. Один раз на сбой, как показ окна в
            // application.cpp; так же и при сбое Unlock после «Отключить» из
            // трея — окно показано ради карточки блокировки (ADR-018, T20).
            const unlockFailed = next.network_lock === "network_unlock_failed"
                && state.network_lock !== "network_unlock_failed"
            if (!next.closed && ((next.quit_failed && !state.quit_failed) || unlockFailed)) {
                page = 0
                settingsSection = ""
            }
            state = next
            if (next.startup && next.startup.request_id === startupPending && next.startup.save !== "pending") startupPending = ""
            completeRouting(next.routing_ack)
            continueReconnect(next)
            if (searchQueued && !next.busy && !next.pending) searchDelay.restart()
            parseError = ""
            if (window.localImportActive && next.busy) window.localImportObserved = true
            if (window.localImportActive && (next.error || (window.localImportObserved && !next.busy))) window.localImportActive = false
            if (!window.localImportActive && !next.busy && !next.pending) window.localImportSaving = false
            if (next.source_error) {
                subscriptionImport = false
                importResultPending = false
                importedCount = 0
                skippedImportCount = 0
            }
            const newSubscription = subscriptionImport && next.source_id !== null
                && next.source_id !== subscriptionImportPreviousSource
            // approve_refresh отменяет устанавливающееся системное подключение: ждём его итога.
            if (next.pending && !next.busy && !next.system_busy && !importAutoConfirmed) {
                // Подтверждение без окна: та же команда и тот же commit backend, что у ручного
                // сохранения, поэтому проверки generation/revision не меняются. Отчёт без
                // профилей отбрасывается. Ровно одна попытка на отчёт: при ошибке он остаётся
                // для явного повтора, а не для цикла автоматических повторов.
                subscriptionImport = false
                importAutoConfirmed = true
                importResultPending = true
                importedCount = next.pending.accepted
                skippedImportCount = next.pending.rejected
                // Без принятых профилей причина первой отклонённой строки объясняет ошибку.
                importRejectReason = importedCount === 0 && next.pending.rows.length > 0 ? importReasonText(next.pending.rows[0].code) : ""
                send({command: importedCount > 0 ? "approve_refresh" : "discard_refresh"})
            }
            if (!next.pending) importAutoConfirmed = false
            if (!next.pending && !next.busy && !next.source_error) {
                if (importResultPending) {
                    importResultPending = false
                    showImportResult(importedCount, skippedImportCount)
                    importedCount = 0
                    skippedImportCount = 0
                } else if (newSubscription && next.total > 0) {
                    // Чистый импорт сохраняется ядром без промежуточного отчёта.
                    subscriptionImport = false
                    showImportResult(next.total, 0)
                }
            }
        } catch (_) {
            parseError = tr("Не удалось прочитать состояние приложения.", "Could not read application state.")
        }
    }
    // Ключ `display_status` вычисляет backend (ADR-021): окно и трей показывают
    // один статус, тексты совпадают с trayState() в application.cpp (тест
    // `окно_и_трей_показывают_одинаковый_статус`). «Подключено» — только после
    // успешной проверки связности туннеля; блокировка без сессии — «Сеть
    // заблокирована» (ADR-018).
    function statusText(key) {
        const statuses = {
            initializing: ["Инициализация…", "Initializing…"],
            network_blocked: ["Сеть заблокирована", "Network blocked"],
            checking: ["Проверка соединения…", "Checking connection…"],
            connected: ["Подключено", "Connected"],
            no_internet: ["Подключено, но сайты не открываются", "Connected, but websites do not open"],
            rules_verified: ["Правила подтверждены; доступ не подтверждён", "Rules verified; connectivity unverified"],
            recovery_required: ["Требуется восстановление сети", "Network recovery required"],
            preparing: ["Подготовка…", "Preparing…"],
            stopping: ["Отключение…", "Stopping…"],
            unknown: ["Состояние сети неизвестно", "Network state unknown"],
            error: ["Ошибка подключения", "Connection error"],
            disconnected: ["Отключено", "Disconnected"],
            unavailable: ["Состояние недоступно", "State unavailable"]
        }
        const pair = statuses[key] || statuses.unavailable
        return tr(pair[0], pair[1])
    }
    // Без ключа (снимка backend ещё нет) — как пустой ключ в trayState().
    readonly property string displayStatus: state.display_status || "initializing"
    // Предупреждающий цвет точки и строки статуса.
    readonly property bool statusWarning: ["network_blocked", "recovery_required", "no_internet"].indexOf(displayStatus) >= 0
    function mainStatusText() {
        return statusText(displayStatus)
    }
    function tcpStatusText(status) {
        const values = {
            reachable: ["TCP доступен", "TCP reachable"],
            not_applicable: ["Неприменимо: UDP или неизвестный транспорт", "Not applicable: UDP or unknown transport"],
            resolver_unavailable: ["DNS недоступен: требуется systemd-resolved с Varlink", "DNS unavailable: systemd-resolved with Varlink is required"],
            dns_failed: ["Не удалось разрешить DNS-имя", "DNS resolution failed"],
            connect_failed: ["Не удалось установить TCP-соединение", "TCP connection failed"],
            dns_timeout: ["Истекло время DNS-запроса", "DNS timed out"],
            connect_timeout: ["Истекло время TCP-соединения", "TCP connection timed out"],
            cancelled: ["TCP-проверка отменена", "TCP check cancelled"]
        }
        const pair = values[status]
        return pair ? tr(pair[0], pair[1]) : tr("Результат недоступен", "Result unavailable")
    }
    function tcpTimingText(result) {
        if (!result) return ""
        const dns = result.dns_ms !== null && result.dns_ms !== undefined
            ? "DNS: " + result.dns_ms + tr(" мс", " ms")
            : (["reachable", "connect_failed", "connect_timeout"].indexOf(result.status) >= 0
                ? tr("DNS не потребовался", "DNS not needed") : "DNS: —")
        const tcp = result.connect_ms !== null && result.connect_ms !== undefined
            ? tr("TCP, медиана: ", "TCP median: ") + result.connect_ms + tr(" мс", " ms") : "TCP: —"
        const samples = result.samples_ms ? result.samples_ms.length : 0
        return dns + " · " + tcp + " · " + tr("выборки: ", "samples: ") + samples + "/" + result.samples_requested
    }
    function tcpEndpointText(result) {
        if (!result) return ""
        const host = result.host.indexOf(":") >= 0 ? "[" + result.host + "]" : result.host
        return result.name + " · " + host + ":" + result.port
            + (result.selected_address ? tr(" · адрес: ", " · address: ") + result.selected_address : "")
    }
    function tcpCheckedAtText(result) {
        if (!result) return ""
        if (!result.checked_at_ms) return tr("Время проверки недоступно", "Check time unavailable")
        return tr("Проверено: ", "Checked: ")
            + new Date(result.checked_at_ms).toLocaleString(Qt.locale(language === "ru" ? "ru_RU" : "en_US"))
    }
    function networkObservationText() {
        const available = tr("доступно", "available")
        const unavailable = tr("недоступно", "unavailable")
        return tr("Наблюдение за изменениями: маршруты — ", "Change monitoring: routes — ")
            + (state.network_routes ? available : unavailable)
            + "; DNS — " + (state.network_resolver ? available : unavailable)
            + "; NetworkManager — " + (state.network_manager ? available : unavailable)
    }
    // Коды совпадают с docs/specs/diagnostic-message-catalog.json.
    function importReasonText(code) {
        const reasons = {
            malformed_uri: ["Некорректная ссылка", "Malformed URI"],
            unsupported_protocol: ["Протокол не поддерживается", "Unsupported protocol"],
            invalid_port: ["Некорректный порт", "Invalid port"],
            invalid_host: ["Некорректный адрес", "Invalid host"],
            invalid_credentials: ["Некорректные учётные данные", "Invalid credentials"],
            invalid_encoding: ["Некорректная кодировка", "Invalid encoding"],
            invalid_json: ["Некорректный JSON", "Invalid JSON"],
            too_large: ["Превышен размер записи", "Record too large"],
            duplicate_parameter: ["Повторяющийся параметр", "Duplicate parameter"],
            conflicting_parameter: ["Конфликт параметров", "Conflicting parameters"],
            unknown_parameter: ["Неизвестный параметр", "Unknown parameter"],
            unsupported_transport: ["Транспорт не поддерживается", "Unsupported transport"],
            unsupported_security: ["Защита не поддерживается", "Unsupported security"],
            unsupported_cipher: ["Шифр не поддерживается", "Unsupported cipher"],
            unsupported_option: ["Опция не поддерживается", "Unsupported option"],
            unsafe_option: ["Небезопасная опция", "Unsafe option"],
            legacy_option: ["Устаревшая опция", "Legacy option"]
        }
        const reason = reasons[code]
        return reason ? tr(reason[0], reason[1]) : ""
    }
    function isUnsupportedSelector(reason) {
        return reason === "unsupported_selector"
    }

    function errorText(key) {
        const messages = {
            startup: ["Не удалось запустить приложение.", "Could not start the application."],
            keyring_locked: ["Хранилище секретов заблокировано. Разблокируйте системный кошелёк и повторите запуск.", "Secret storage is locked. Unlock the system wallet and restart."],
            keyring_missing: ["Системное хранилище секретов недоступно.", "System secret storage is unavailable."],
            storage: ["Ошибка локального хранилища. Проверьте доступ к данным приложения.", "Local storage error. Check access to application data."],
            logs_save_failed: ["Не удалось сохранить страницу журнала. Проверьте выбранный путь.", "Could not save the log page. Check the selected path."],
            logs_save_durability_unknown: ["Страница журнала опубликована, но надёжность записи не подтверждена.", "The log page was published, but write durability is unconfirmed."],
            catalog: ["Не удалось прочитать каталог приложений.", "Could not read the application catalog."],
            preferences_write: ["Не удалось сохранить настройки. Изменение не применено. Проверьте preferences.json в каталоге данных.", "Could not save settings. The change was not applied. Check preferences.json in the data directory."],
            invalid_input: ["Проверьте введённые данные и адрес подписки.", "Check the input and subscription URL."],
            invalid_ip: ["Проверьте IP-адрес или домен.", "Check the IP address or domain."],
            busy: ["Дождитесь завершения текущей операции.", "Wait for the current operation to finish."],
            source_in_use: ["Сначала отключите прокси, затем удалите подписку.", "Disconnect the proxy before deleting this subscription."],
            refresh_required: ["Загрузка уже завершилась. Проверьте список серверов.", "Loading has already finished. Check the server list."],
            source_required: ["Сначала выберите подписку.", "Select a subscription first."],
            source_requires_vpn: ["Источник обновляется только через VPN — подключитесь.", "This source updates only through the VPN. Connect first."],
            hwid_required: ["Провайдер требует ID устройства. Включите его в настройках подписки.", "The provider requires a device ID. Enable it in subscription settings."],
            hwid_limit: ["Достигнут лимит устройств подписки. Проверьте устройства у провайдера.", "The subscription device limit has been reached. Review devices with your provider."],
            hwid_rejected: ["Провайдер отклонил ID устройства. Обратитесь в поддержку провайдера.", "The provider rejected the device ID. Contact provider support."],
            hwid_redirect: ["Провайдер перенаправляет запрос с ID устройства. Проверьте ссылку подписки.", "The provider redirects device ID requests. Check the subscription link."],
            fetch: ["Не удалось загрузить подписку. Проверьте сеть и адрес. Сохранённые профили не изменены.", "Could not fetch the subscription. Check the network and URL. Saved profiles are unchanged."],
            "import": ["Не удалось распознать профили подписки.", "Could not parse subscription profiles."],
            review_required: ["Сначала подтвердите или отмените текущий импорт.", "Approve or discard the current import first."],
            profile_required: ["Сначала выберите профиль.", "Select a profile first."],
            profile_removed: ["Выбранного сервера больше нет в обновлённой подписке. Выберите другой сервер.", "The selected server is no longer in the updated subscription. Choose another server."],
            profile_unavailable: ["Профиль недоступен или список изменился. Выберите профиль заново.", "The profile is unavailable or the list has changed. Select the profile again."],
            system_unsupported: ["Системное подключение не поддерживается в текущей конфигурации сети. Подробности — в журнале службы yonik-helper.", "The system connection is not supported in the current network configuration. See the yonik-helper service log for details."],
            system_policy_unsupported: ["Текущие правила маршрутизации нельзя применить в системном подключении. Измените или отключите их.", "The current routing rules cannot be applied to the system connection. Change or disable them."],
            system_attribution_unavailable: ["Правила для приложений недоступны на этой системе. Отключите правила по приложениям.", "Per-application rules are unavailable on this system. Disable per-application rules."],
            system_server_unsupported: ["Адрес или транспорт сервера не поддерживается системным подключением. Выберите другой сервер.", "The server address or transport is not supported by the system connection. Choose another server."],
            system_server_unresolved: ["DNS системы не вернул адрес сервера. Проверьте адрес сервера или укажите его IP-адрес.", "The system DNS returned no address for the server. Check the server address or use its IP address."],
            system_dns_unsupported: ["Настройка DNS этой системы не поддерживается системным подключением. Подробности — в журнале службы yonik-helper.", "This system's DNS setup is not supported by the system connection. See the yonik-helper service log for details."],
            system_dns_conflict: ["DNS системы занят другим VPN: в systemd-resolved у него маршрут всех имён (~.). Отключите этот VPN или его DNS и повторите подключение.", "The system DNS is taken by another VPN: it holds the all-names route (~.) in systemd-resolved. Disconnect that VPN or its DNS and connect again."],
            system_vpn_conflict: ["Маршрут к прокси или к DNS идёт через другой VPN. Отключите его или укажите IP-адрес сервера.", "The route to the proxy or DNS goes through another VPN. Disconnect it or use the server IP address."],
            system_route_unsupported: ["Маршрут к серверу прокси не поддерживается. Проверьте другие VPN и маршруты к серверу.", "The route to the proxy server is not supported. Check other VPNs and routes to the server."],
            system_local_exclusion_too_broad: ["Подсеть другого VPN слишком широкая, чтобы пустить её мимо туннеля. Выключите «Сети других VPN напрямую» или сузьте маршруты этого VPN.", "Another VPN's subnet is too broad to bypass the tunnel. Turn off “Other VPN networks direct” or narrow that VPN's routes."],
            system_local_exclusion_overlap: ["Подсеть другого VPN пересекает адрес прокси, его DNS или туннеля. Выключите «Сети других VPN напрямую» или отключите этот VPN.", "Another VPN's subnet overlaps the proxy, its DNS or the tunnel address. Turn off “Other VPN networks direct” or disconnect that VPN."],
            system_local_exclusion_limit: ["Слишком много локальных сетей или сетей других VPN, чтобы пустить их мимо туннеля. Выключите «Локальная сеть напрямую» или «Сети других VPN напрямую».", "Too many local or other VPN networks to bypass the tunnel. Turn off “Local network direct” or “Other VPN networks direct”."],
            routing_preset_unavailable: ["Список «Российские сайты и сервисы напрямую» недоступен. Выключите этот пункт в разделе «Маршрутизация» или проверьте свой список в «Свои правила».", "The “Russian sites and services direct” list is unavailable. Turn it off in Routing or check your custom list under Custom rules."],
            routing_invalid: ["Правила маршрутизации повреждены или превышают лимит. Проверьте их в разделе «Маршрутизация».", "Routing rules are damaged or exceed the limit. Review them in Routing."],
            full_profile_unsupported: ["Этот полный профиль Xray нельзя подключить. Выберите другой сервер.", "This full Xray profile cannot be connected. Choose another server."],
            full_profile_runtime_missing: ["Компонент Xray для полных профилей не установлен системным пакетом или не подходит к нему. Переустановите пакет yonik.", "The Xray component for full profiles is missing from the system package or does not match it. Reinstall the yonik package."],
            server_unsupported_system: ["Сервер работал только через локальный прокси (устаревший REALITY с ALPN h2) и не поддерживается системным подключением. Выберите другой сервер.", "This server only worked through the local proxy (legacy REALITY with ALPN h2) and is not supported by the system connection. Choose another server."],
            helper_busy: ["Системный помощник выполняет операцию. Подождите.", "The system helper is busy. Please wait."],
            routing_rule_unsupported: ["Правило маршрутизации нельзя применить: условие не поддерживается. Выключите или измените правило в «Маршрутизация → Свои правила».", "A routing rule cannot be applied: its condition is unsupported. Disable or edit the rule in Routing → Custom rules."],
            routing_exclusions_app_rules: ["Правила по приложениям пока нельзя совмещать с исключениями «Локальная сеть напрямую» и «Сети других VPN напрямую». Выключите эти исключения или правила по приложениям в разделе «Маршрутизация».", "Per-application rules can’t be combined with the “Local network direct” and “Other VPN networks direct” exceptions yet. Turn off these exceptions or the per-application rules in Routing."],
            system_denied: ["Нет разрешения на системное подключение.", "System connection authorization denied."],
            system_owner_lost: ["Helper перезапущен. Проверьте состояние сети.", "Helper restarted. Check network state."],
            system_timeout: ["Время ожидания helper истекло. Исход неизвестен.", "Helper timed out. Outcome unknown."],
            system_version_mismatch: ["Версии приложения и системного помощника не совпадают. Перезапустите помощник (systemctl restart yonik-helper) или приложение.", "The application and system helper versions do not match. Restart the helper (systemctl restart yonik-helper) or the application."],
            system_unavailable: ["Системный помощник недоступен. Убедитесь, что он установлен и служба yonik-helper запущена (systemctl status yonik-helper).", "The system helper is unavailable. Make sure it is installed and the yonik-helper service is running (systemctl status yonik-helper)."],
            engine_config: ["Этот сервер нельзя использовать для системного подключения. Выберите другой сервер.", "This server cannot be used for the system connection. Choose another server."],
            engine_failed: ["Не удалось подготовить профиль к подключению. Повторите подключение.", "Could not prepare the profile for connecting. Try connecting again."],
            tcp_failed: ["Не удалось выполнить TCP-проверку. Повторите попытку.", "Could not complete the TCP check. Try again."],
            cancelled: ["Операция отменена.", "Operation cancelled."],
            cleanup_failed: ["Не удалось завершить отключение. Повторите остановку перед выходом.", "Cleanup failed. Retry stopping before quitting."],
            network_locked: ["Сеть заблокирована после прошлого подключения, чтобы трафик не ушёл мимо VPN. Подключитесь или разблокируйте сеть.", "The network is blocked after the previous connection so that traffic does not bypass the VPN. Connect or unblock the network."],
            network_lock_connection_lost: ["Подключение прервалось. Сеть заблокирована, чтобы трафик не ушёл мимо VPN. Подключитесь снова или разблокируйте сеть.", "The connection was interrupted. The network is blocked so that traffic does not bypass the VPN. Connect again or unblock the network."],
            network_unlock_failed: ["Не удалось снять блокировку сети: интернет недоступен. Повторите «Разблокировать сеть» или подключитесь.", "Could not remove the network block: the internet is unavailable. Retry “Unblock network” or connect."],
            connectivity_failed: ["Сервер подключён, но сайты через него не открываются. Выберите другой сервер; проверка повторится автоматически.", "The server is connected, but websites do not open through it. Choose another server; the check repeats automatically."]
        }
        const startupMessages = {
            preferences_conflict: ["Настройки изменены другим writer. Показаны актуальные значения; проверьте их и повторите действие явно.", "Settings changed by another writer. Current values are shown; review them and explicitly retry."],
            startup_conflict: ["Настройки изменились. Проверьте актуальные значения и повторите действие.", "Settings changed. Review current values and retry."],
            startup_binding: ["Сервер автоподключения или хранилище недоступны. Если вы заменяли базу или хранилище ключей, перезапустите приложение и подключитесь к серверу вручную.", "The autoconnect server or storage is unavailable. If you replaced the database or the key storage, restart the application and connect to a server manually."],
            startup_target_missing: ["Автоподключению пока не к чему подключаться. Подключитесь к серверу один раз — приложение запомнит его.", "Autoconnect has no server yet. Connect to a server once and the app will remember it."],
            startup_profile_missing: ["Сервера, к которому вы подключались последним, больше нет в подписке. Выберите сервер и подключитесь — он станет новым для автоподключения.", "The server you last connected to is no longer in the subscription. Choose a server and connect; it becomes the new autoconnect server."],
            startup_timeout: ["Система слишком долго не отвечала при запуске приложения. Подключитесь вручную.", "The system took too long to respond while the app was starting. Connect manually."],
            startup_save_timeout: ["Настройки не сохранены: система слишком долго не отвечала. Повторите.", "Settings not saved: the system took too long to respond. Try again."],
            startup_admission: ["Не удалось проверить состояние сети. Подключитесь вручную.", "Could not check the network state. Connect manually."],
            startup_network_locked: ["Сеть заблокирована после прошлого сеанса. Разблокируйте сеть или подключитесь вручную.", "The network is blocked after the previous session. Unblock the network or connect manually."],
            startup_session_active: ["Подключение в этот момент уже было установлено.", "A connection was already active at that moment."],
            startup_review_pending: ["В этот момент сохранялось обновление подписки. Подключитесь вручную.", "A subscription update was being saved at that moment. Connect manually."],
            startup_xdg: ["Настройки сохранены, но применение записи XDG не подтверждено. Чужие файлы сохранены.", "Settings saved, but XDG entry application is unconfirmed. Foreign files are preserved."],
            startup_xdg_unknown: ["Запись XDG опубликована, надёжность записи неизвестна. Автоподключение в этом запуске заблокировано.", "XDG entry published; durability unknown. Autoconnect blocked in this run."]
        }
        const editorMessages = {
            action: ["Недопустимое действие правила маршрутизации.", "Invalid routing rule action."],
            format: ["Некорректный формат черновика маршрутизации.", "Invalid routing draft format."],
            duplicate_parameter: ["Повторяющийся параметр", "Duplicate parameter"],
            unsupported_option: ["Опция не поддерживается", "Unsupported option"],
            routing_stale: ["Черновик изменился. Ввод сохранён в форме; откройте актуальное правило заново или явно создайте новое.", "The draft changed. Input is preserved in the form; reopen the current rule or explicitly create a new one."],
            routing_ack_identity: ["Ответ сохранения не совпал с правилом. Ввод сохранён; проверьте черновик.", "Save response did not match the rule. Input is preserved; check the draft."],
            routing_storage: ["Черновик не сохранён: повреждение или конфликт БД. Исходник сохранён; перезапустите приложение.", "Draft not saved: damaged database or conflict. Original preserved; restart the application."],
            domain: ["Некорректный домен", "Invalid domain"], cidr: ["Некорректный IP/CIDR: проверьте биты сети", "Invalid IP/CIDR: check network bits"],
            executable: ["Введите абсолютный путь без . и .. или точное имя с префиксом name:", "Enter an absolute path without . and .. or an exact name with the name: prefix"],
            broad: ["Подтвердите правило для любого трафика", "Confirm matching all traffic"],
            ports: ["Порты назначения: 1–65535, до 16 непустых диапазонов.", "Destination ports: 1–65535, up to 16 nonempty ranges."],
            ports_overlap: ["Диапазоны портов пересекаются или повторяются.", "Port ranges overlap or repeat."],
            protocols: ["Укажите tcp и/или udp без повторов.", "Enter tcp and/or udp without duplicates."],
            transport_input: ["Проверьте формат протоколов и диапазонов портов.", "Check protocol and port range syntax."],
            id: ["Недопустимый или повторяющийся ID", "Invalid or duplicate ID"],
            limit: ["Лимит: 256 правил, 64 значения в группе, 4096 байт в значении", "Limit: 256 rules, 64 values per group, 4096 bytes per value"]
        }
        const pair = messages[key] || startupMessages[key] || editorMessages[key]
        return pair ? tr(pair[0], pair[1]) : tr("Категория ошибки отсутствует в каталоге сообщений.", "The error category is missing from the message catalog.")
    }

    DesktopBridge {
        id: backend
        onSnapshot_jsonChanged: window.readSnapshot()
    }
    Component.onCompleted: { backend.initialize(); readSnapshot(); backend.dispatch(JSON.stringify({command: "subscription_visibility", visible: window.visible})) }
    onVisibleChanged: backend.dispatch(JSON.stringify({command: "subscription_visibility", visible: window.visible}))
    Shortcut {
        sequence: "Escape"
        enabled: !noticesDialog.visible && !subscriptionOptionsDialog.visible && !addDialog.visible && !configImportDialog.visible && !renameDialog.visible && !deleteDialog.visible
        onActivated: window.back()
    }

    component PlainLabel: Label {
        textFormat: Text.PlainText
        color: window.ink
        wrapMode: Text.Wrap
    }
    component SectionTitle: PlainLabel {
        font.pixelSize: 22
        font.family: displayFont.status === FontLoader.Ready ? displayFont.name : window.font.family
        font.weight: Font.DemiBold
    }
    component SmallLabel: PlainLabel {
        color: window.muted
        font.pixelSize: 13
    }


    component ChoiceBox: ComboBox {
        id: choice
        implicitHeight: 42
        leftPadding: 10
        rightPadding: 30
        indicator: PlainLabel {
            x: choice.width - width - 9
            anchors.verticalCenter: parent.verticalCenter
            text: "⌄"
            color: choice.enabled ? window.accent : window.muted
            font.pixelSize: 20
        }
        background: Rectangle {
            implicitWidth: 136
            radius: 10
            color: window.surface
            border.color: choice.activeFocus ? window.accent : window.line
        }
    }

    component ActionButton: Button {
        id: control
        implicitHeight: 44
        leftPadding: 16
        rightPadding: 16
        Accessible.name: text
        function activateFromKeyboard() {
            if (!enabled) return
            if (checkable) toggle()
            clicked()
        }
        Keys.onReturnPressed: event => { if (!event.isAutoRepeat) control.activateFromKeyboard() }
        Keys.onEnterPressed: event => { if (!event.isAutoRepeat) control.activateFromKeyboard() }
        contentItem: PlainLabel {
            text: control.text
            font: control.font
            color: !control.enabled ? window.muted : (control.highlighted ? "#100e14" : window.ink)
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
        }
        background: Rectangle {
            radius: 10
            property color hoverColor: control.down ? "#35283f" : control.hovered ? "#26212b" : window.surface
            color: control.highlighted && control.enabled ? window.accent : hoverColor
            border.width: control.activeFocus ? 2 : 1
            border.color: control.activeFocus ? window.accent : window.line
            opacity: control.enabled ? 1 : 0.55
            Behavior on hoverColor { ColorAnimation { duration: window.reducedMotion ? 0 : 160 } }
            Behavior on opacity { NumberAnimation { duration: window.reducedMotion ? 0 : 120 } }
        }
    }
    component SettingsRow: ActionButton {
        id: row
        property string description: ""
        property string symbol: ""
        property bool network: false
        Layout.fillWidth: true
        implicitHeight: Math.max(55, contentItem.implicitHeight + 14)
        leftPadding: 16; rightPadding: 16
        contentItem: RowLayout {
            spacing: 14
            Rectangle {
                implicitWidth: 36; implicitHeight: 36; radius: 10; color: row.network ? "#252e2c" : "#2a2033"
                PlainLabel { anchors.centerIn: parent; text: row.symbol; color: row.network ? window.mint : window.accent; font.pixelSize: 21 }
            }
            ColumnLayout {
                Layout.fillWidth: true; spacing: 5
                PlainLabel { Layout.fillWidth: true; text: row.text; font.weight: Font.Medium; font.pixelSize: 15 }
                SmallLabel { text: row.description; Layout.fillWidth: true; font.pixelSize: 12 }
            }
            PlainLabel { text: "›"; color: window.muted; font.pixelSize: 24 }
        }
    }
    component HelpButton: ActionButton {
        id: help
        property string explanation: ""
        text: "?"
        implicitWidth: 32
        implicitHeight: 32
        leftPadding: 6
        rightPadding: 6
        Accessible.name: window.tr("Подробнее", "More information")
        Accessible.description: explanation
        ToolTip {
            parent: help
            visible: help.hovered || help.activeFocus || help.down
            delay: 200
            timeout: 15000
            width: Math.min(340, window.width - 80)
            contentItem: PlainLabel { text: help.explanation; font.pixelSize: 13 }
            background: Rectangle { color: "#302638"; border.color: "#675174"; radius: 10 }
        }
    }
    component PanelScroll: ScrollView {
        readonly property bool atStart: contentItem.atYBeginning
        readonly property bool atEnd: contentItem.atYEnd
        readonly property bool moving: contentItem.moving
        clip: true
        contentWidth: availableWidth
        ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
        Component.onCompleted: contentItem.boundsBehavior = Flickable.StopAtBounds
    }
    component MintSwitch: Switch {
        id: control
        Layout.fillWidth: true
        implicitHeight: Math.max(38, contentItem.implicitHeight + 12)
        spacing: 10
        indicator: Rectangle {
            implicitWidth: 38
            implicitHeight: 22
            radius: 11
            x: control.width - width
            y: (control.height - height) / 2
            color: control.checked ? "#18362e" : window.color
            border.color: control.activeFocus ? window.accent : control.checked ? window.mint : window.line
            Rectangle {
                width: 14
                height: 14
                radius: 7
                y: 4
                x: control.checked ? parent.width - width - 4 : 4
                color: control.checked ? window.mint : window.muted
            }
        }
        contentItem: PlainLabel {
            rightPadding: control.indicator.width + control.spacing
            text: control.text
            color: control.enabled ? window.ink : window.muted
            verticalAlignment: Text.AlignVCenter
        }
    }
    component SettingsTabs: RowLayout {
        id: tabs
        required property var pages
        property int currentIndex: 0
        Layout.fillWidth: true
        spacing: 5
        Repeater {
            model: tabs.pages
            delegate: ActionButton {
                required property int index
                required property var modelData
                objectName: modelData.id
                Layout.fillWidth: true
                Layout.minimumWidth: 0
                implicitHeight: 36
                leftPadding: 5
                rightPadding: 5
                text: modelData.label
                highlighted: tabs.currentIndex === index
                Accessible.checkable: true
                Accessible.checked: highlighted
                onClicked: tabs.currentIndex = index
            }
        }
    }
    component SettingsGroup: Rectangle {
        default property alias rows: groupContent.data
        Layout.fillWidth: true
        implicitHeight: groupContent.implicitHeight + 20
        radius: 12
        color: window.surface
        border.color: window.line
        ColumnLayout {
            id: groupContent
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.top: parent.top
            anchors.margins: 10
            spacing: 8
        }
    }
    component Divider: Rectangle { Layout.fillWidth: true; implicitHeight: 1; color: window.line }
    component DarkDialog: Dialog {
        id: dialog
        padding: window.width <= 400 ? 14 : 20
        Overlay.modal: Rectangle { color: "#ab0c0a10" }
        background: Rectangle { color: window.surface; radius: 16; border.color: window.line }
        header: PlainLabel {
            text: dialog.title
            font.pixelSize: 19
            font.weight: Font.DemiBold
            leftPadding: 20; rightPadding: 20; topPadding: 20; bottomPadding: 8
        }
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: window.height < 720 ? 18 : 28
        spacing: window.height < 720 ? 12 : 20
        RowLayout {
            Layout.fillWidth: true
            ActionButton {
                objectName: "homeButton"
                visible: window.page !== 0
                text: "‹"
                implicitWidth: 44
                leftPadding: 8; rightPadding: 8
                font.pixelSize: 22
                Accessible.name: window.tr("Назад", "Back")
                onClicked: window.back()
            }
            RowLayout {
                spacing: 10
                Image {
                    Layout.preferredWidth: 28
                    Layout.preferredHeight: 28
                    source: "qrc:/icons/yonik.svg"
                    sourceSize.width: 56
                    sourceSize.height: 56
                }
                PlainLabel {
                    text: "yonik"; font.pixelSize: 27
                    font.family: displayFont.status === FontLoader.Ready ? displayFont.name : window.font.family
                    font.weight: Font.DemiBold
                }
            }
            Item { Layout.fillWidth: true }
            ActionButton {
                objectName: "settingsButton"
                visible: window.page !== 2
                implicitWidth: 44
                leftPadding: 8; rightPadding: 8
                text: "⚙"
                font.family: "Noto Sans"
                font.pixelSize: 27
                Accessible.name: window.tr("Настройки", "Settings")
                onClicked: window.openSettings()
            }
        }
        StackLayout {
            Layout.fillWidth: true
            Layout.fillHeight: true
            currentIndex: window.page
            PanelScroll {
                id: homeScroll
                ColumnLayout {
                    width: homeScroll.availableWidth
                    height: Math.max(implicitHeight, homeScroll.availableHeight)
                    spacing: 0
                    SmallLabel {
                        visible: window.height >= 720
                        text: window.tr("ПОДКЛЮЧЕНИЕ", "CONNECTION")
                        font.pixelSize: 11; font.letterSpacing: 2
                        Layout.bottomMargin: 12
                    }
                    ActionButton {
                        id: serverCard
                        objectName: "serverPickerButton"
                        Layout.fillWidth: true
                        implicitHeight: window.height < 720 ? 80 : 92
                        leftPadding: 18; rightPadding: 18
                        enabled: window.state.ready && !window.state.closed
                        Accessible.name: window.tr("Выбрать сервер", "Choose server") + ": " + serverName.text
                        onClicked: window.page = 1
                        background: Rectangle {
                            radius: 20
                            border.color: serverCard.activeFocus ? window.accent : serverCard.hovered ? "#755589" : "#493254"
                            border.width: serverCard.activeFocus ? 2 : 1
                            gradient: Gradient {
                                GradientStop { position: 0; color: serverCard.down ? "#352340" : "#2a1b36" }
                                GradientStop { position: 1; color: "#17101f" }
                            }
                            Behavior on border.color { ColorAnimation { duration: window.reducedMotion ? 0 : 160 } }
                        }
                        contentItem: RowLayout {
                            spacing: 14
                            Rectangle {
                                implicitWidth: 44; implicitHeight: 44; radius: 14; color: "#372544"
                                PlainLabel { anchors.centerIn: parent; text: "◎"; color: "#d9c6fc"; font.pixelSize: 28 }
                            }
                            ColumnLayout {
                                Layout.fillWidth: true; spacing: 5
                                SmallLabel { text: window.state.can_stop ? window.tr("Текущий сервер", "Current server") : window.tr("Сервер", "Server"); font.pixelSize: 11 }
                                PlainLabel {
                                    id: serverName
                                    objectName: "mainServerName"
                                    Layout.fillWidth: true
                                    text: (window.state.can_stop ? window.state.active_name : window.state.selected_name) || window.tr("Выберите сервер", "Choose a server")
                                    maximumLineCount: 1; elide: Text.ElideRight; font.weight: Font.Medium; font.pixelSize: 17
                                }
                            }
                            PlainLabel { text: "›"; color: "#d9c6fc"; font.pixelSize: 28 }
                        }
                    }
                    Item { Layout.fillHeight: true; Layout.minimumHeight: 24 }
                    Button {
                        id: powerButton
                        objectName: "mainConnectButton"
                        Layout.alignment: Qt.AlignHCenter
                        implicitWidth: Math.min(window.width - 100, window.height < 720 ? 164 : 224); implicitHeight: implicitWidth
                        scale: down ? 0.96 : hovered && enabled ? 1.025 : 1
                        Behavior on scale { ScaleAnimator { duration: window.reducedMotion ? 0 : 160; easing.type: Easing.OutCubic } }
                        enabled: window.state.ready && !window.state.closed && !window.disconnecting && (window.state.can_stop || (window.state.can_connect && window.selectionConfirmed))
                        Accessible.name: window.actionText
                        text: window.actionText
                        onClicked: window.send({command: window.state.can_stop ? "stop" : "connect"})
                        Keys.onReturnPressed: if (enabled) clicked()
                        Keys.onEnterPressed: if (enabled) clicked()
                        background: Rectangle {
                            radius: width / 2
                            color: "#17101f"
                            border.color: powerButton.activeFocus ? "#d9c6fc" : "#483253"
                            border.width: powerButton.activeFocus ? 3 : 1
                            Rectangle {
                                anchors.fill: parent; anchors.margins: -12
                                radius: width / 2; color: "transparent"; border.color: "#271c30"
                            }
                            Rectangle {
                                anchors.fill: parent; anchors.margins: 12; radius: width / 2
                                gradient: Gradient {
                                    GradientStop { position: 0; color: window.state.can_stop ? "#392746" : "#d9c6fc" }
                                    GradientStop { position: 1; color: window.state.can_stop ? "#1d1427" : "#b69ad9" }
                                }
                                border.color: window.state.can_stop ? "#c4a5f3" : "#e2d3f8"
                                opacity: powerButton.enabled ? (powerButton.down ? 0.8 : 1) : 0.65
                            }
                        }
                        contentItem: Item {
                            Canvas {
                                anchors.centerIn: parent; width: 64; height: 64
                                property color stroke: window.state.can_stop ? window.accent : "#100e14"
                                onStrokeChanged: requestPaint()
                                onVisibleChanged: if (visible) requestPaint()
                                onPaint: {
                                    const ctx = getContext("2d"); ctx.reset(); ctx.strokeStyle = stroke; ctx.lineWidth = 3.5; ctx.lineCap = "round"
                                    ctx.beginPath(); ctx.arc(32, 33, 23, -Math.PI / 2 + 0.6, 3 * Math.PI / 2 - 0.6); ctx.stroke()
                                    ctx.beginPath(); ctx.moveTo(32, 5); ctx.lineTo(32, 31); ctx.stroke()
                                }
                            }
                        }
                    }
                    RowLayout {
                        Layout.alignment: Qt.AlignHCenter; Layout.maximumWidth: homeScroll.availableWidth; Layout.topMargin: window.height < 720 ? 20 : 26; spacing: 9
                        Rectangle {
                            implicitWidth: 7; implicitHeight: 7; radius: 4
                            color: window.statusWarning ? window.warning : window.accent
                        }
                        PlainLabel {
                            objectName: "mainStatusLabel"
                            Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter
                            font.pixelSize: 22; font.weight: Font.Medium
                            text: window.mainStatusText()
                            color: window.statusWarning ? window.warning : window.ink
                            Accessible.role: Accessible.StaticText
                        }
                    }
                    SmallLabel {
                        objectName: "mainNetworkLockLabel"
                        visible: window.state.ready && !!window.state.network_lock
                        maximumLineCount: 4; elide: Text.ElideRight
                        Layout.fillWidth: true; Layout.topMargin: visible ? (window.height < 720 ? 8 : 10) : 0
                        horizontalAlignment: Text.AlignHCenter
                        color: window.warning
                        text: window.state.network_lock ? window.errorText(window.state.network_lock) : ""
                    }
                    SmallLabel {
                        // Автоподключение при запуске не выполнено: конкретная причина, пока
                        // пользователь не подключился сам.
                        objectName: "mainStartupLabel"
                        visible: window.state.ready && !window.state.can_stop && !!window.startupBlockedReason
                        maximumLineCount: 3; elide: Text.ElideRight
                        Layout.fillWidth: true; Layout.topMargin: visible ? (window.height < 720 ? 8 : 10) : 0
                        horizontalAlignment: Text.AlignHCenter
                        color: window.warning
                        text: visible ? window.tr("Автоподключение не выполнено. ", "Autoconnect did not run. ") + window.errorText(window.startupBlockedReason) : ""
                    }
                    SmallLabel {
                        objectName: "mainErrorLabel"
                        maximumLineCount: 3; elide: Text.ElideRight
                        Layout.fillWidth: true; Layout.topMargin: window.height < 720 ? 8 : 10
                        horizontalAlignment: Text.AlignHCenter
                        text: window.parseError || (window.connectionError ? window.errorText(window.connectionError)
                            // Туннель работает, а проверка связности не прошла: совет сменить сервер.
                            : window.displayStatus === "no_internet" ? window.errorText("connectivity_failed")
                            : window.state.can_stop ? (window.disconnecting ? "" : window.actionText)
                            : window.state.selected_name ? (!window.selectionConfirmed ? window.tr("Применяем выбор сервера…", "Applying server selection…")
                                : window.state.connect_blocker ? window.blockerText(window.state.connect_blocker)
                                : window.tr("Нажмите, чтобы подключиться", "Press to connect"))
                            : window.selectionRemoved ? window.blockerText(window.state.connect_blocker)
                            : window.state.sources.length > 0 ? window.tr("Выберите сервер", "Choose a server")
                            : window.tr("Добавьте подписку и выберите сервер", "Add a subscription and choose a server"))
                    }
                    SmallLabel {
                        // Выход не состоялся: helper не подтвердил Stop. Следующий выход
                        // закрывает приложение без Stop и Unlock (ADR-018).
                        objectName: "mainQuitFailedLabel"
                        visible: !!window.state.quit_failed && !window.state.closed
                        maximumLineCount: 4; elide: Text.ElideRight
                        Layout.fillWidth: true; Layout.topMargin: visible ? (window.height < 720 ? 8 : 10) : 0
                        horizontalAlignment: Text.AlignHCenter
                        color: window.warning
                        text: window.tr("Выход не выполнен: помощник не подтвердил остановку. Повторите «Отключить» или выйдите ещё раз — приложение закроется без отключения, а сеть останется заблокированной.", "Quit did not finish: the helper did not confirm the stop. Retry Disconnect, or quit again — the app will close without disconnecting and the network will stay blocked.")
                    }
                    ActionButton {
                        objectName: "mainConnectBlockerAction"
                        readonly property var blocker: window.state.connect_blocker || null
                        Layout.alignment: Qt.AlignHCenter
                        Layout.maximumWidth: homeScroll.availableWidth
                        Layout.topMargin: visible ? 10 : 0
                        visible: window.state.ready && !window.state.can_stop && (!!window.state.selected_name && window.selectionConfirmed || window.selectionRemoved) && !!blocker && !!blocker.target
                        text: window.blockerActionText(blocker ? blocker.target : "")
                        onClicked: window.openBlockerTarget(blocker)
                    }
                    ActionButton {
                        // «Подключить» остаётся на основной кнопке: блокировка Connect не запрещает.
                        objectName: "mainUnlockButton"
                        Layout.alignment: Qt.AlignHCenter
                        Layout.maximumWidth: homeScroll.availableWidth
                        Layout.topMargin: visible ? 10 : 0
                        visible: window.state.ready && !window.state.closed && !!window.state.network_lock
                        enabled: !window.state.system_busy
                        text: window.tr("Разблокировать сеть", "Unblock network")
                        onClicked: window.send({command: "system_unlock"})
                    }
                    // Одна строка текущего режима: главный экран не превращается в настройки.
                    ActionButton {
                        objectName: "mainRoutingChip"
                        Layout.alignment: Qt.AlignHCenter
                        Layout.maximumWidth: homeScroll.availableWidth
                        Layout.topMargin: window.height < 720 ? 10 : 14
                        implicitHeight: 34
                        leftPadding: 14; rightPadding: 14
                        font.pixelSize: 13
                        visible: window.state.ready && typeof window.state.routing_mode === "string"
                        enabled: !window.state.closed && !window.profileRouting
                        text: window.routingSummary()
                        onClicked: window.openRouting()
                    }
                    // Строка показывает выбор, а сессия ещё работает с прежним:
                    // без подсказки режим на главном экране расходился бы с трафиком.
                    SmallLabel {
                        objectName: "mainRoutingReconnectHint"
                        Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter
                        visible: window.routingReconnectNeeded || window.routingReconnectPending
                        Layout.topMargin: visible ? 8 : 0
                        text: window.tr("Новые настройки маршрутизации применятся после переподключения", "New routing settings apply after reconnecting")
                    }
                    // С причиной отказа новой сессии кнопки нет: причину показывает раздел.
                    ActionButton {
                        objectName: "mainRoutingReconnectButton"
                        Layout.alignment: Qt.AlignHCenter
                        Layout.maximumWidth: homeScroll.availableWidth
                        Layout.topMargin: visible ? 6 : 0
                        visible: window.routingReconnectPending || (window.routingReconnectNeeded && !window.state.reconnect_blocker)
                        text: window.routingReconnectPending ? window.tr("Переподключение…", "Reconnecting…") : window.tr("Переподключиться", "Reconnect")
                        enabled: window.routingReconnectNeeded && !window.state.reconnect_blocker && !window.routingReconnectPending && !window.routingPending && !window.state.system_busy
                        onClicked: window.reconnectRouting()
                    }
                    SmallLabel {
                        objectName: "selectedNextServerLabel"
                        Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter
                        visible: window.state.can_stop && !!window.state.selected_name && window.state.selected_name !== window.state.active_name
                        Layout.topMargin: visible ? 12 : 0
                        text: window.tr("Выбран для следующего подключения: ", "Selected for next connection: ") + window.state.selected_name + window.tr(" · после отключения", " · after disconnecting")
                    }
                    Item { Layout.fillHeight: true; Layout.minimumHeight: 24 }
                }
            }
            PanelScroll {
                id: serversScroll
                ColumnLayout {
                width: serversScroll.availableWidth
                height: Math.max(implicitHeight, serversScroll.availableHeight)
                spacing: 8
                RowLayout {
                    SectionTitle { Layout.fillWidth: true; text: window.tr("Серверы", "Servers") }
                    ActionButton { objectName: "addSourceButton"; highlighted: true; text: window.tr("Добавить", "Add"); leftPadding: 8; rightPadding: 8; enabled: window.state.ready && !window.state.busy && !window.state.pending; onClicked: window.openAdd() }
                }
                RowLayout {
                    ChoiceBox {
                        id: overviewSources
                        objectName: "profileSourceFilter"
                        Layout.fillWidth: true
                        model: window.state.sources; textRole: "name"; valueRole: "id"
                        currentIndex: { for (let i = 0; i < window.state.sources.length; ++i) if (window.state.sources[i].id === window.state.source_id) return i; return -1 }
                        displayText: {
                            const activeSource = window.state.sources.find(source => source.id === window.state.source_id)
                            return activeSource ? window.subscriptionName(activeSource)
                                : window.state.source_name || window.tr("Нет подписок", "No subscriptions")
                        }
                        delegate: ItemDelegate {
                            id: sourceOption
                            required property var modelData
                            required property int index
                            readonly property bool selectedSource: modelData.id === window.state.source_id
                            objectName: "subscriptionChoice_" + modelData.id
                            width: overviewSources.width
                            height: 42
                            highlighted: overviewSources.highlightedIndex === index
                            background: Rectangle {
                                color: sourceOption.selectedSource ? window.selectedSurface
                                    : sourceOption.highlighted || sourceOption.hovered ? "#24202c" : window.surface
                            }
                            contentItem: RowLayout {
                                PlainLabel { Layout.fillWidth: true; text: window.subscriptionName(sourceOption.modelData); maximumLineCount: 1; elide: Text.ElideRight }
                                PlainLabel { visible: sourceOption.selectedSource; text: "✓"; color: window.mint; Accessible.name: window.tr("Выбрана", "Selected") }
                            }
                        }
                        onActivated: window.selectSource(currentValue)
                        enabled: window.state.ready && !window.state.busy && count > 0
                        Accessible.name: window.tr("Подписка", "Subscription")
                    }
                    ActionButton { objectName: "refreshSourceButton"; text: "↻"; Accessible.name: window.tr("Обновить подписку", "Refresh subscription"); enabled: window.state.ready && window.state.source_local === false && window.state.source_id !== null && !window.state.busy && !window.state.pending; onClicked: window.send({command: "refresh"}) }
                    ActionButton { objectName: "sourceOptionsButton"; text: "⋯"; leftPadding: 8; rightPadding: 8; Accessible.name: window.tr("Параметры подписки", "Source options"); enabled: window.state.ready && !window.state.pending; onClicked: subscriptionOptionsDialog.open() }
                }
                SmallLabel { objectName: "localSourceLabel"; visible: window.state.source_local === true; text: window.tr("Локальный источник", "Local source") }
                RowLayout {
                    visible: window.state.sources_total > 64
                    SmallLabel { Layout.fillWidth: true; text: window.tr("Подписки: ", "Subscriptions: ") + (window.state.sources_offset + 1) + "–" + (window.state.sources_offset + window.state.sources.length) + " / " + window.state.sources_total }
                    ActionButton { objectName: "sourcePreviousButton"; text: "‹"; enabled: !window.state.busy && window.state.sources_offset > 0; onClicked: window.send({command: "source_page", offset: Math.max(0, window.state.sources_offset - 64)}) }
                    ActionButton { objectName: "sourceNextButton"; text: "›"; enabled: !window.state.busy && window.state.sources_offset + window.state.sources.length < window.state.sources_total; onClicked: window.send({command: "source_page", offset: window.state.sources_offset + 64}) }
                }
                RowLayout {
                    visible: window.sourceFeedbackText() !== "" || !!window.parseError || (window.state.busy && window.localImportActive)
                    SmallLabel { objectName: "subscriptionFeedback"; Layout.fillWidth: true; maximumLineCount: 3; elide: Text.ElideRight; color: window.sourceError || window.parseError ? window.warning : window.sourceLoading || window.state.pending ? window.muted : window.importHasWarnings ? window.warning : window.mint; text: window.parseError || window.sourceFeedbackText() }
                    ActionButton { objectName: "cancelSourceRefreshButton"; visible: window.sourceLoading; enabled: window.state.busy && window.state.refresh_source_id !== undefined && window.state.refresh_source_id !== null && typeof window.state.refresh_token === "string"; text: window.tr("Отмена", "Cancel"); onClicked: window.send({command: "cancel_refresh", id: window.state.refresh_source_id, token: window.state.refresh_token}) }
                    ActionButton { objectName: "cancelImportButton"; visible: window.state.busy && window.localImportActive; text: window.tr("Отменить импорт", "Cancel import"); onClicked: window.send({command: "cancel_local_import"}) }
                    ActionButton { objectName: "importRetryButton"; visible: window.importFailed; enabled: !!window.state.pending && window.state.pending.accepted > 0; text: window.tr("Повторить", "Retry"); onClicked: window.retryImport() }
                    ActionButton { objectName: "importDiscardButton"; visible: window.importFailed; text: window.tr("Отменить", "Discard"); onClicked: window.send({command: "discard_refresh"}) }
                }
                ColumnLayout {
                    visible: window.localImportSaving && !!window.state.pending && (window.importFailed || window.importBackupRetry)
                    Layout.fillWidth: true
                    spacing: 6
                    SmallLabel { Layout.fillWidth: true; text: window.tr("Перед первым сохранением создайте зашифрованную резервную копию. Сохранение повторится автоматически.", "Create an encrypted backup before the first save. Saving will be retried automatically.") }
                    Flow {
                        Layout.fillWidth: true
                        spacing: 8
                        ActionButton { objectName: "importBackupButton"; enabled: !window.state.busy && window.state.ready; text: window.tr("Создать резервную копию…", "Create backup…"); onClicked: { window.importBackupRetry = true; localBackupFile.open() } }
                        ActionButton { objectName: "importBackupCancelButton"; visible: window.localBackupAck !== null && window.state.busy; enabled: window.localBackupAck !== null && window.localBackupAck.phase !== "cancelling"; text: window.tr("Отменить резервную копию", "Cancel backup"); onClicked: window.send({command: "maintenance_cancel", request_id: window.localBackupAck.request_id}) }
                    }
                    SmallLabel { objectName: "importBackupFeedback"; Layout.fillWidth: true; visible: window.localBackupAck !== null; text: window.localBackupAck === null ? "" : window.localBackupAck.phase === "complete" ? window.tr("Резервная копия готова.", "Backup ready.") : window.localBackupAck.error ? window.errorText(window.localBackupAck.error) : window.tr("Подготовка резервной копии…", "Preparing backup…") }
                }
                RowLayout {
                    TextField { id: search; objectName: "profileSearch"; background: Rectangle { color: window.surface; radius: 10; border.color: search.activeFocus ? window.accent : window.line } Layout.fillWidth: true; placeholderText: window.tr("Поиск серверов", "Search servers"); maximumLength: 256; selectByMouse: true; enabled: window.state.ready; onTextEdited: { window.searchQueued = true; searchDelay.restart() } onAccepted: { searchDelay.stop(); window.query(0) } Accessible.name: window.tr("Поиск серверов", "Search servers") }
                    ActionButton { objectName: "clearSearchButton"; visible: search.text.length > 0; text: "×"; Accessible.name: window.tr("Сбросить поиск", "Clear search"); enabled: !window.state.busy; onClicked: { search.clear(); searchDelay.stop(); window.query(0) } }
                }
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.fillHeight: window.state.profiles.length === 0
                        Layout.minimumHeight: window.state.profiles.length ? 48 : 172
                        Layout.preferredHeight: window.state.profiles.length
                            ? Math.min(window.state.profiles.length * 51 + 2, Math.max(155, serversScroll.availableHeight - 162))
                            : 172
                        color: "transparent"
                        ListView {
                            id: profileList
                            objectName: "profileList"
                            anchors.fill: parent
                            anchors.margins: 1
                            clip: true
                            model: window.state.profiles
                            reuseItems: true
                            spacing: 5
                            onCountChanged: if (count === 0) positionViewAtBeginning()
                            Connections {
                                target: window
                                function onStateChanged() {
                                    if (profileList.displayedOffset !== window.state.offset
                                            || profileList.displayedSource !== window.state.source_id
                                            || profileList.displayedSearch !== (window.state.search || "")) {
                                        profileList.displayedOffset = window.state.offset
                                        profileList.displayedSource = window.state.source_id
                                        profileList.displayedSearch = window.state.search || ""
                                        profileList.positionViewAtBeginning()
                                    }
                                }
                            }
                            property int displayedOffset: 0
                            property var displayedSource: null
                            property string displayedSearch: ""
                            boundsBehavior: Flickable.StopAtBounds
                            ScrollBar.vertical: ScrollBar {}
                            delegate: ItemDelegate {
                                id: profileRow
                                objectName: (modelData.kind === "xray" ? "nativeProfile_" : "profileSelect_") + modelData.id
                                required property var modelData
                                required property int index
                                width: ListView.view.width
                                height: 46
                                topPadding: 3
                                bottomPadding: 3
                                highlighted: window.catalogKind(window.state.selected_kind) === modelData.kind && window.state.selected_profile === modelData.id
                                background: Rectangle {
                                    color: profileRow.highlighted ? window.selectedSurface : profileRow.hovered ? "#24202c" : window.surface
                                    border.color: profileRow.activeFocus || profileRow.highlighted ? window.accent : window.line
                                    radius: 8
                                    Rectangle { width: 2; height: parent.height / 2; anchors.verticalCenter: parent.verticalCenter; radius: 1; color: window.accent; visible: profileRow.highlighted }
                                }
                                enabled: window.state.ready && !window.state.busy
                                Accessible.name: modelData.name + ", " + (modelData.kind === "xray" ? window.tr("Полный профиль Xray", "Full Xray profile") : modelData.host)
                                onClicked: if (modelData.selectable !== false) window.selectProfile(modelData.id, modelData.kind)
                                Keys.onReturnPressed: if (enabled) clicked()
                                Keys.onEnterPressed: if (enabled) clicked()
                                contentItem: RowLayout {
                                    spacing: 12
                                    PlainLabel {
                                        Layout.fillWidth: true
                                        text: profileRow.modelData.name
                                        elide: Text.ElideRight
                                        maximumLineCount: 1
                                        font.weight: profileRow.highlighted ? Font.DemiBold : Font.Medium
                                        ToolTip.visible: truncated && profileRow.hovered
                                        ToolTip.text: text
                                    }
                                    SmallLabel {
                                        visible: !profileRow.modelData.available
                                        text: window.tr("Недоступен", "Unavailable")
                                        color: window.warning
                                    }
                                    SmallLabel {
                                        visible: profileRow.highlighted
                                        text: "✓"
                                        color: window.mint
                                        Accessible.name: window.tr("Выбран", "Selected")
                                    }
                                    ToolButton {
                                        id: favoriteButton
                                        objectName: "profileFavorite_" + profileRow.modelData.kind + "_" + profileRow.modelData.id
                                        Layout.preferredWidth: 36
                                        Layout.preferredHeight: 36
                                        background: Rectangle {
                                            radius: 8
                                            color: favoriteButton.hovered || favoriteButton.activeFocus ? "#372a45" : "transparent"
                                        }
                                        text: profileRow.modelData.favorite ? "★" : "☆"
                                        font.pixelSize: 19
                                        palette.buttonText: profileRow.modelData.favorite ? window.accent : window.muted
                                        Accessible.name: profileRow.modelData.favorite ? window.tr("Убрать из избранного", "Remove from favorites") : window.tr("В избранное", "Add to favorites")
                                        enabled: window.state.ready && !window.state.busy
                                        onClicked: window.send({command: "catalog_favorite", kind: profileRow.modelData.kind, id: profileRow.modelData.id, page: window.state.catalog_page, value: !profileRow.modelData.favorite})
                                    }

                                }
                            }
                        }
                        ColumnLayout {
                            anchors.centerIn: parent
                            width: Math.min(parent.width - 40, 400)
                            visible: window.state.profiles.length === 0 && !window.state.busy
                            spacing: 10
                            PlainLabel { Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter; text: window.state.sources.length === 0 ? window.tr("Начните с подписки", "Start with a subscription") : window.tr("Профили не найдены", "No profiles found"); font.pixelSize: 20 }
                            SmallLabel { Layout.fillWidth: true; horizontalAlignment: Text.AlignHCenter; text: window.state.sources.length === 0 ? window.tr("Добавьте ссылку, проверьте импорт и выберите сервер.", "Add a link, review the import and choose a server.") : window.tr("Обновите подписку или измените условия поиска.", "Refresh the subscription or change the search filters.") }
                            ActionButton { objectName: "emptyProfilesAction"; Layout.alignment: Qt.AlignHCenter; text: window.state.sources.length === 0 ? window.tr("Добавить подписку", "Add subscription") : search.text.length > 0 ? window.tr("Сбросить поиск", "Clear search") : window.tr("Обновить", "Refresh"); enabled: !window.state.busy && !window.state.pending; onClicked: { if (window.state.sources.length === 0) window.openAdd(); else if (search.text.length > 0) { search.clear(); searchDelay.stop(); window.query(0) } else window.send({command: "refresh"}) } }
                        }
                    }
                    RowLayout {
                        visible: window.state.total > 200
                        SmallLabel { text: window.state.total > 0 ? (window.state.offset + 1) + "–" + (window.state.offset + window.state.profiles.length) + " / " + window.state.total : window.tr("Нет профилей", "No profiles"); Layout.fillWidth: true }
                        ActionButton { objectName: "profilePreviousButton"; text: window.tr("Назад", "Previous"); enabled: window.state.offset > 0 && !window.state.busy; onClicked: window.query(Math.max(0, window.state.offset - 200)) }
                        ActionButton { objectName: "profileNextButton"; text: window.tr("Далее", "Next"); enabled: window.state.offset + window.state.profiles.length < window.state.total && !window.state.busy; onClicked: window.query(window.state.offset + 200) }
                    }


                Item { Layout.fillHeight: true; visible: window.state.profiles.length > 0 }

            }
            }
            ColumnLayout {
                spacing: 14
                SectionTitle { visible: window.settingsSection === ""; text: window.tr("Настройки", "Settings") }
                PlainLabel { Layout.fillWidth: true; wrapMode: Text.Wrap; visible: !!window.state.preferences_warning; text: window.tr("Файл настроек повреждён или имеет неизвестный формат. Применены значения по умолчанию; исходник preferences.json сохранён, запись заблокирована.", "Settings are damaged or unsupported. Defaults are active; the original preferences.json is preserved and writes are blocked.") }
                PlainLabel { objectName: "preferencesDurabilityWarning"; Layout.fillWidth: true; wrapMode: Text.Wrap; visible: !!window.state.preferences_durability_warning; color: window.warning; text: window.tr("Настройки применены, файл обновлён. Не удалось подтвердить синхронизацию каталога: сохранность при сбое питания неизвестна. Откат не выполнен.", "Settings were applied and the file was updated. Directory synchronization could not be confirmed: durability after power loss is unknown. No rollback was performed.") }
                ScrollView {
                    id: settingsIndexScroll
                    objectName: "settingsIndexScroll"
                    visible: window.settingsSection === ""
                    Layout.fillWidth: true; Layout.fillHeight: true
                    clip: true
                    ColumnLayout {
                        width: settingsIndexScroll.availableWidth
                        spacing: 5
                        SettingsRow { objectName: "settingsRoutingButton"; text: window.tr("Маршрутизация", "Routing"); description: window.state.routing_mode === "all" ? window.tr("Всё через VPN", "Everything through VPN") : window.tr("По правилам", "Rule-based"); symbol: "⇄"; onClicked: window.settingsSection = "routing" }
                        SettingsRow { objectName: "settingsConnectionButton"; text: window.tr("Подключение", "Connection"); description: window.tr("Системный помощник и блокировка сети", "System helper and network lock"); symbol: "◎"; network: true; onClicked: window.settingsSection = "connection" }
                        SettingsRow { objectName: "settingsDiagnosticsButton"; text: window.tr("Диагностика", "Diagnostics"); description: window.tr("Доступность TCP и журнал", "TCP reachability and logs"); symbol: "≋"; network: true; onClicked: window.settingsSection = "diagnostics" }
                        SettingsRow { objectName: "settingsMaintenanceButton"; text: window.tr("Резервная копия", "Backup"); description: window.tr("Зашифрованная копия и восстановление в новый файл", "Encrypted backup and restore to a new file"); symbol: "⇩"; onClicked: window.settingsSection = "maintenance" }
                        SettingsRow { objectName: "settingsScheduleButton"; text: window.tr("Запуск", "Startup"); description: window.tr("Запуск при входе и автоподключение", "Start at login and autoconnect"); symbol: "↻"; onClicked: window.settingsSection = "schedule" }
                        SettingsRow { objectName: "settingsAppearanceButton"; text: window.tr("Интерфейс", "Appearance"); description: window.tr("Язык приложения", "Application language"); symbol: "Aa"; onClicked: window.settingsSection = "appearance" }
                        SettingsRow { objectName: "settingsAboutButton"; text: window.tr("О приложении", "About"); description: window.tr("Сборка и поведение окна", "Build and window behavior"); symbol: "i"; onClicked: window.settingsSection = "about" }
                        // Выход доступен и без трея (GNOME без AppIndicator): то же действие,
                        // что пункт трея, — Stop, затем Unlock (ADR-018).
                        ActionButton {
                            objectName: "settingsQuitButton"
                            Layout.fillWidth: true; Layout.topMargin: 10
                            text: window.tr("Выйти и отключиться", "Quit and Disconnect")
                            enabled: !window.state.closed
                            onClicked: backend.shutdown()
                        }
                    }
                }
                Loader {
                    id: settingsPanel
                    objectName: "settingsPanel"
                    Layout.fillWidth: true; Layout.fillHeight: true
                    visible: window.settingsSection !== ""
                    active: window.page === 2 && window.settingsSection !== ""
                    sourceComponent: window.settingsSection === "routing" ? routingPanel : window.settingsSection === "diagnostics" ? diagnosticsPanel
                        : window.settingsSection === "maintenance" ? maintenancePanel
                        : window.settingsSection === "schedule" ? schedulePanel
                        : window.settingsSection === "appearance" ? appearancePanel
                        : window.settingsSection === "about" ? aboutPanel : connectionPanel
                    onLoaded: if (item && !window.reducedMotion) panelEntrance.restart()
                    OpacityAnimator { id: panelEntrance; target: settingsPanel; from: 0.6; to: 1; duration: 120 }
                }
            }
        }
    }
    Component {
        id: maintenancePanel
        MaintenanceView {
            nextRequestId: function() { window.maintenanceRequestSequence += 1; return window.maintenanceRequestSequence }
            sendCommand: function(command) { window.send(command) }
            errorText: function(key) { return window.errorText(key) }
            english: window.language === "en"
            available: window.state.maintenance_available === true && window.editable
            revision: window.state.revision || 0
            response: window.state.maintenance_ack || null
        }
    }
    Component {
        id: routingPanel
        ColumnLayout {
            id: routingRoot
            spacing: 10
            // «Свои правила» свёрнуты по умолчанию (ADR-014).
            property bool advancedOpen: false
            readonly property bool rulesMode: window.state.routing_mode !== "all"
            Component.onCompleted: {
                if (window.routingAdvancedRequest) { advancedOpen = true; window.routingAdvancedRequest = false }
                if (window.routingTabRequest >= 0) { routingTabs.currentIndex = window.routingTabRequest; window.routingTabRequest = -1 }
            }
            SectionTitle { Layout.fillWidth: true; text: window.tr("Маршрутизация", "Routing") }
            PanelScroll {
                id: routingScroll
                Layout.fillWidth: true
                Layout.fillHeight: true
                objectName: "routingScroll"
                ColumnLayout {
                    width: routingScroll.availableWidth
                    spacing: 12
                    SmallLabel {
                        objectName: "routingProfileNote"
                        Layout.fillWidth: true
                        visible: window.profileRouting
                        color: window.warning
                        text: window.tr("Маршрутизация задана профилем: полный профиль Xray применяет собственные правила. Настройки ниже действуют для остальных серверов.", "Routing is set by the profile: a full Xray profile applies its own rules. The settings below apply to other servers.")
                    }
                    ColumnLayout {
                        id: routingSimple
                        objectName: "routingSimple"
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        spacing: 8
                        enabled: !window.profileRouting && window.state.ready && !window.state.closed && !window.routingPending && !window.routingReconnectPending && typeof window.state.routing_revision === "number"
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 5
                            ActionButton {
                                objectName: "routingModeRules"
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                text: window.tr("По правилам", "Rule-based")
                                highlighted: routingRoot.rulesMode
                                Accessible.checkable: true
                                Accessible.checked: highlighted
                                onClicked: if (!routingRoot.rulesMode) window.sendRoutingSimple({mode: "rules"})
                            }
                            ActionButton {
                                objectName: "routingModeAll"
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                text: window.tr("Всё через VPN", "Everything through VPN")
                                highlighted: !routingRoot.rulesMode
                                Accessible.checkable: true
                                Accessible.checked: highlighted
                                onClicked: if (routingRoot.rulesMode) window.sendRoutingSimple({mode: "all"})
                            }
                        }
                        SmallLabel {
                            objectName: "routingModeDescription"
                            Layout.fillWidth: true
                            text: routingRoot.rulesMode
                                ? window.routingRulesDescription()
                                : window.tr("Весь интернет-трафик идёт через сервер. Свои правила и российские сайты не применяются, но сохраняются.", "All internet traffic goes through the server. Custom rules and Russian sites are not applied but are kept.")
                        }
                        PlainLabel { Layout.topMargin: 4; text: window.tr("Исключения", "Exceptions"); font.weight: Font.Medium }
                        CheckBox {
                            objectName: "routingRuDirect"
                            Layout.fillWidth: true
                            text: window.tr("Российские сайты и сервисы напрямую", "Russian sites and services direct")
                            enabled: routingRoot.rulesMode
                            checked: window.state.routing_ru_direct === true
                            nextCheckState: function() { return checkState }
                            onClicked: window.sendRoutingSimple({ru_direct: !checked})
                        }
                        SmallLabel {
                            Layout.fillWidth: true
                            text: (routingRoot.rulesMode ? window.tr("Банки, Госуслуги, маркетплейсы и сервисы, которые не открываются из-за рубежа, работают без VPN.", "Banks, government and shopping services that block foreign traffic work without VPN.")
                                : window.tr("Действует только в режиме «По правилам».", "Applies only in Rule-based mode."))
                                + (window.state.presets && window.state.presets.builtin ? window.tr(" Встроенный список от ", " Built-in list from ") + window.state.presets.builtin.date + "." : "")
                        }
                        CheckBox {
                            objectName: "routingLanDirect"
                            Layout.fillWidth: true
                            text: window.tr("Локальная сеть напрямую", "Local network direct")
                            checked: window.state.routing_lan_direct === true
                            nextCheckState: function() { return checkState }
                            onClicked: window.sendRoutingSimple({lan: !checked})
                        }
                        SmallLabel { Layout.fillWidth: true; text: window.tr("Роутер, принтер, NAS и другие устройства вашей сети. DNS-запросы к ним всё равно идут через VPN.", "Router, printers, NAS and other devices on your network. DNS queries to them still go through the VPN.") }
                        CheckBox {
                            objectName: "routingLocalVpnDirect"
                            Layout.fillWidth: true
                            text: window.tr("Сети других VPN напрямую", "Other VPN networks direct")
                            checked: window.state.routing_local_vpn_direct === true
                            nextCheckState: function() { return checkState }
                            onClicked: window.sendRoutingSimple({local_vpn: !checked})
                        }
                        SmallLabel { Layout.fillWidth: true; text: window.tr("Рабочий WireGuard или OpenVPN, запущенный до подключения, продолжит работать вместе с Yonik.", "A work WireGuard or OpenVPN started before connecting keeps working alongside Yonik.") }
                        PlainLabel {
                            objectName: "routingSimpleError"
                            Layout.fillWidth: true
                            visible: window.routingCommand === "routing_simple" && !!(window.routingFeedback && window.routingFeedback.error)
                            color: window.warning
                            text: window.errorText(window.routingFeedback ? window.routingFeedback.error || "" : "")
                        }
                    }
                    SettingsGroup {
                        objectName: "routingReconnectBanner"
                        visible: window.routingReconnectNeeded || window.routingReconnectPending || window.routingReconnectFailed
                        SmallLabel { Layout.fillWidth: true; visible: window.routingReconnectNeeded || window.routingReconnectPending; text: window.tr("Подключение работает с прежними настройками маршрутизации.", "The connection still uses the previous routing settings.") }
                        ActionButton {
                            objectName: "routingReconnectButton"
                            Layout.fillWidth: true
                            visible: window.routingReconnectNeeded || window.routingReconnectPending
                            highlighted: true
                            text: window.routingReconnectPending ? window.tr("Переподключение…", "Reconnecting…") : window.tr("Переподключиться, чтобы применить", "Reconnect to apply")
                            enabled: window.routingReconnectNeeded && !window.state.reconnect_blocker && !window.routingReconnectPending && !window.routingPending && !window.state.system_busy
                            onClicked: window.reconnectRouting()
                        }
                        PlainLabel {
                            objectName: "routingReconnectBlocker"
                            Layout.fillWidth: true
                            visible: window.routingReconnectNeeded && !window.routingReconnectPending && !!window.state.reconnect_blocker
                            color: window.warning
                            text: window.state.reconnect_blocker ? window.blockerText(window.state.reconnect_blocker) : ""
                        }
                        PlainLabel {
                            objectName: "routingReconnectError"
                            Layout.fillWidth: true
                            visible: window.routingReconnectFailed
                            color: window.warning
                            text: window.errorText(window.routingFeedback ? window.routingFeedback.error || "" : "")
                        }
                    }
                    ActionButton {
                        objectName: "routingAdvancedToggle"
                        Layout.fillWidth: true
                        text: routingRoot.advancedOpen ? window.tr("Скрыть свои правила", "Hide custom rules")
                            : window.tr("Свои правила (%1) ›", "Custom rules (%1) ›").arg(window.state.routing && window.state.routing.rules ? window.state.routing.rules.length : 0)
                        Accessible.checkable: true
                        Accessible.checked: routingRoot.advancedOpen
                        onClicked: routingRoot.advancedOpen = !routingRoot.advancedOpen
                    }
                    ColumnLayout {
                        objectName: "routingAdvanced"
                        visible: routingRoot.advancedOpen
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        spacing: 10
                        SmallLabel {
                            objectName: "routingAdvancedModeBanner"
                            Layout.fillWidth: true
                            visible: !routingRoot.rulesMode
                            color: window.warning
                            text: window.tr("Свои правила действуют только в режиме «По правилам».", "Custom rules apply only in Rule-based mode.")
                        }
                        SettingsTabs {
                            id: routingTabs
                            pages: [
                                {id: "routingRulesTab", label: window.tr("Правила", "Rules")},
                                {id: "routingEditorTab", label: window.tr("Редактор", "Editor")},
                                {id: "routingListsTab", label: window.tr("Свой список", "Custom list")},
                                {id: "routingCheckTab", label: window.tr("Проверка", "Check")}
                            ]
                        }
                        ColumnLayout {
                            id: editor
                            Layout.minimumWidth: 0
                            objectName: "routingEditor"
                            enabled: window.state.selected_kind !== "xray" && window.state.ready && !window.state.closed && !window.routingPending
                            property double catalogExpectedId: 0
                            property bool catalogRequestLimit: false
                            readonly property var displayedCatalog: catalogExpectedId > 0 && window.state.routing_catalog && window.state.routing_catalog.request_id === catalogExpectedId ? window.state.routing_catalog : null
                            function invalidateCatalog() { catalogExpectedId = 0 }
                            function requestCatalog(offset) {
                                invalidateCatalog()
                                const id = window.nextCatalogRequestId()
                                catalogRequestLimit = id === 0
                                if (!id) return
                                catalogExpectedId = id
                                window.send({command: "routing_catalog", request_id: id, processes: processCatalog.checked, query: catalogQuery.text, offset: offset})
                            }
                            property var formRevision: window.state.routing_revision
                            property double pendingRequest: 0
                            property string saveError: ""
                            function settle() {
                                const ack = window.routingFeedback
                                if (!pendingRequest || !ack || ack.request_id !== pendingRequest) return
                                pendingRequest = 0
                                saveError = ack.error || ""
                                if (!saveError) {
                                    selectedId = ack.saved_id
                                    formRevision = window.state.routing_revision
                                }
                            }
                            Connections { target: window; function onRoutingFeedbackChanged() { editor.settle() } }
                            Layout.fillWidth: true
                            spacing: 12
                            property bool advanced: false
                            property double selectedId: 0
                            property var transport: undefined
                            property var platformSources: undefined
                            function newRule() {
                                resetPlatformSources()
                                transport = undefined
                                selectedId = 0
                                formRevision = window.state.routing_revision
                                saveError = ""
                                executableInput.clear()
                                domainInput.clear()
                                cidrInput.clear()
                                protocolInput.clear()
                                portInput.clear()
                                actionInput.currentIndex = 1
                                domainSubdomains.checked = true
                                editor.simpleGroup = 1
                                enabledInput.checked = true
                                broadInput.checked = false
                            }
                            function resetPlatformSources() { platformSources = undefined }
                            property int simpleGroup: 0
                            function values(text) { return text.split("\n").map(s => s.trim()).filter(s => s.length > 0) }
                            function load(rule) {
                                transport = rule.transport === undefined ? undefined : JSON.parse(JSON.stringify(rule.transport))
                                protocolInput.text = transport && transport.transport_protocols ? transport.transport_protocols.join(",") : ""
                                portInput.text = transport && transport.destination_ports ? transport.destination_ports.map(p => p[0] === p[1] ? String(p[0]) : p[0] + "-" + p[1]).join(",") : ""
                                platformSources = rule.platform_sources === undefined ? undefined : JSON.parse(JSON.stringify(rule.platform_sources))
                                selectedId = rule.id
                                formRevision = window.state.routing_revision
                                saveError = ""
                                executableInput.text = rule.executables.join("\n")
                                const suffixesOnly = rule.domains.length > 0 && rule.domains.every(value => value.startsWith("*."))
                                domainSubdomains.checked = suffixesOnly
                                domainInput.text = rule.domains.map(value => suffixesOnly ? value.slice(2) : value).join("\n")
                                const groups = [rule.executables, rule.domains, rule.destinations]
                                const activeGroups = groups.map((values, index) => values.length ? index : -1).filter(index => index >= 0)
                                editor.simpleGroup = activeGroups.length ? activeGroups[0] : 1
                                cidrInput.text = rule.destinations.join("\n")
                                actionInput.currentIndex = ["proxy", "direct", "block"].indexOf(rule.action)
                                enabledInput.checked = rule.enabled
                                broadInput.checked = false
                            }
                            function order(id, delta, remove) {
                                let ids = window.state.routing.rules.map(r => r.id)
                                let index = ids.indexOf(id)
                                if (remove) {
                                    window.sendRouting({command: "routing_delete", id: id})
                                    return
                                }
                                if (index + delta >= 0 && index + delta < ids.length) {
                                    let other = ids[index + delta]; ids[index + delta] = id; ids[index] = other
                                }
                                window.sendRouting({command: "routing_order", ids: ids})
                            }
                            ColumnLayout {
                                visible: routingTabs.currentIndex === 0
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                spacing: 8
                                SmallLabel { Layout.fillWidth: true; text: window.tr("Один набор правил для серверных профилей всех подписок. Изменения действуют при следующем подключении.", "One rule list for server profiles from all subscriptions. Changes take effect on the next connection.") }
                                ActionButton { Layout.fillWidth: true; text: window.tr("Новое правило", "New rule"); highlighted: true; onClicked: { editor.newRule(); routingTabs.currentIndex = 1 } }
                                RowLayout {
                                    objectName: "routingDefaultRow"
                                    PlainLabel { text: window.tr("Остальной трафик", "Other traffic") }
                                    ChoiceBox { model: ["Proxy", "Direct", "Block"]; currentIndex: window.state.routing ? ["proxy", "direct", "block"].indexOf(window.state.routing.default_action) : 0; onActivated: window.sendRouting({command: "routing_default", action: ["proxy", "direct", "block"][currentIndex]}) }
                                }
                                Repeater {
                                    model: window.state.routing ? window.state.routing.rules : []
                                    delegate: ColumnLayout {
                                        id: ruleRow
                                        required property var modelData
                                        Layout.fillWidth: true
                                        PlainLabel { objectName: "routingRuleTitle" + ruleRow.modelData.id; Layout.fillWidth: true; color: window.routingRuleRequest === ruleRow.modelData.id ? window.warning : window.ink; text: "#" + ruleRow.modelData.id + " · " + ruleRow.modelData.action + (ruleRow.modelData.enabled ? "" : window.tr(" · выключено", " · disabled")) }
                                        SmallLabel { Layout.fillWidth: true; text: (ruleRow.modelData.transport ? window.tr("Транспортное условие (активация недоступна) · ", "Transport condition (activation unavailable) · ") : "") + (ruleRow.modelData.platform_sources && ruleRow.modelData.platform_sources.length ? window.tr("Платформенный селектор неприменим на Linux", "Platform selector is unsupported on Linux") : (ruleRow.modelData.executables.concat(ruleRow.modelData.domains, ruleRow.modelData.destinations).join(" ∧/∨ ") || window.tr("Любой трафик: перекрывает последующие правила", "Any traffic: shadows following rules"))) }
                                        RowLayout {
                                            ActionButton { objectName: "routingEdit" + ruleRow.modelData.id; text: window.tr("Изменить", "Edit"); onClicked: { editor.load(ruleRow.modelData); routingTabs.currentIndex = 1 } }
                                            ActionButton { objectName: "routingUp" + ruleRow.modelData.id; text: "↑"; Accessible.name: window.tr("Выше", "Move up"); onClicked: editor.order(ruleRow.modelData.id, -1, false) }
                                            ActionButton { text: "↓"; Accessible.name: window.tr("Ниже", "Move down"); onClicked: editor.order(ruleRow.modelData.id, 1, false) }
                                            ActionButton { objectName: "routingDelete" + ruleRow.modelData.id; text: "×"; Accessible.name: window.tr("Удалить", "Delete"); onClicked: editor.order(ruleRow.modelData.id, 0, true) }
                                        }
                                        ActionButton { objectName: "routingDuplicate" + ruleRow.modelData.id; text: window.tr("Дублировать", "Duplicate"); onClicked: { editor.load(ruleRow.modelData); editor.selectedId = 0; editor.formRevision = window.state.routing_revision; routingTabs.currentIndex = 1 } }
                                        Divider {}
                                    }
                                }
                                SmallLabel { Layout.fillWidth: true; text: window.tr("Для применения правил системный помощник должен подтвердить доступ. Проверка правил сама по себе не проверяет подключение и привязку приложений.", "The system helper must confirm access before applying rules. Rule validation alone does not verify connectivity or application attribution.") }
                            }
                            ColumnLayout {
                                visible: routingTabs.currentIndex === 1
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                spacing: 8
                                ActionButton { objectName: "routingModeButton"; text: editor.advanced ? window.tr("Простой режим", "Simple mode") : window.tr("Расширенный режим", "Advanced mode"); onClicked: editor.advanced = !editor.advanced }
                                SmallLabel { visible: editor.advanced; Layout.fillWidth: true; text: window.tr("Совпасть должны все группы. Внутри группы достаточно одной строки.", "All groups must match. Within each group, one matching line is enough.") }
                                ChoiceBox { visible: !editor.advanced; model: [window.tr("Программа", "Executable"), window.tr("Домен", "Domain"), "IP / CIDR"]; currentIndex: editor.simpleGroup; onActivated: editor.simpleGroup = currentIndex }
                                PlainLabel { objectName: "routingRuleIdentity"; text: editor.selectedId ? window.tr("Редактирование #", "Editing #") + editor.selectedId : window.tr("Новое правило", "New rule") }
                                SmallLabel { visible: editor.advanced || editor.simpleGroup === 0; Layout.fillWidth: true; text: window.tr("Путь или точное имя процесса", "Path or exact process name") }
                                TextArea { visible: editor.advanced || editor.simpleGroup === 0; id: executableInput; objectName: "routingExecutable"; Layout.fillWidth: true; placeholderText: "/usr/bin/browser\nname:browser"; wrapMode: TextEdit.Wrap; selectByMouse: true }
                                SmallLabel { visible: editor.advanced || editor.simpleGroup === 0; Layout.fillWidth: true; text: window.tr("Для правил по процессам требуется системная атрибуция. Частичные имена ядро Xray не поддерживает.", "Process rules require system attribution. Xray does not support partial names.") }
                                ActionButton {
                                    id: catalogToggle
                                    objectName: "routingCatalogToggle"
                                    visible: editor.advanced || editor.simpleGroup === 0
                                    checkable: true
                                    text: checked ? window.tr("Скрыть каталог программ", "Hide applications")
                                                  : window.tr("Выбрать программу…", "Choose an application…")
                                }
                                SettingsGroup {
                                    visible: catalogToggle.visible && catalogToggle.checked
                                    TextField { id: catalogQuery; objectName: "routingCatalogQuery"; onTextChanged: editor.invalidateCatalog(); Layout.fillWidth: true; placeholderText: window.tr("Поиск программы", "Search applications") }
                                    CheckBox { id: processCatalog; objectName: "routingCatalogProcesses"; onCheckedChanged: editor.invalidateCatalog(); text: window.tr("Запущенные процессы", "Running processes") }
                                    ActionButton { objectName: "routingCatalogLoad"; text: window.tr("Загрузить каталог", "Load catalog"); onClicked: editor.requestCatalog(0) }
                                    SmallLabel { objectName: "routingCatalogLimit"; Layout.fillWidth: true; visible: editor.catalogRequestLimit; text: window.tr("Исчерпан счётчик запросов каталога. Перезапустите приложение.", "Catalog request counter exhausted. Restart the application.") }
                                    SmallLabel { Layout.fillWidth: true; text: window.tr("Выберите программу, чтобы подставить её путь. PID нужен только для справки.", "Select an application to insert its path. The PID is shown for reference only.") }
                                    SmallLabel { Layout.fillWidth: true; visible: !!editor.displayedCatalog && editor.displayedCatalog.incomplete; text: window.tr("Каталог неполный: достигнут лимит или нет доступа", "Incomplete catalog: limit reached or access denied") }
                                    Repeater {
                                        objectName: "routingCatalogRows"
                                        model: editor.displayedCatalog ? editor.displayedCatalog.items : []
                                        delegate: ActionButton {
                                            required property var modelData
                                            Layout.fillWidth: true
                                            text: modelData.name + (modelData.pid ? " · PID " + modelData.pid : "") + (modelData.executable ? " · " + modelData.executable : window.tr(" · не поддерживается: ", " · unsupported: ") + modelData.unsupported)
                                            enabled: !!modelData.executable
                                            onClicked: { executableInput.text = modelData.executable; catalogToggle.checked = false }
                                        }
                                    }
                                    RowLayout {
                                        visible: !!editor.displayedCatalog && editor.displayedCatalog.total > 32
                                        ActionButton { objectName: "routingCatalogPrevious"; text: window.tr("Назад", "Previous"); enabled: !!editor.displayedCatalog && editor.displayedCatalog.offset > 0; onClicked: editor.requestCatalog(Math.max(0, editor.displayedCatalog.offset - 32)) }
                                        ActionButton { objectName: "routingCatalogNext"; text: window.tr("Далее", "Next"); enabled: !!editor.displayedCatalog && editor.displayedCatalog.offset + 32 < editor.displayedCatalog.total; onClicked: editor.requestCatalog(editor.displayedCatalog.offset + 32) }
                                    }
                                }
                                SmallLabel { visible: editor.advanced || editor.simpleGroup === 1; text: window.tr("Домен", "Domain") }
                                TextArea { visible: editor.advanced || editor.simpleGroup === 1; id: domainInput; objectName: "routingDomain"; Layout.fillWidth: true; placeholderText: "example.org"; wrapMode: TextEdit.Wrap; selectByMouse: true }
                                CheckBox { id: domainSubdomains; objectName: "routingDomainSubdomains"; visible: editor.advanced || editor.simpleGroup === 1; text: window.tr("Включая поддомены", "Include subdomains") }
                                SmallLabel { visible: editor.advanced || editor.simpleGroup === 2; text: window.tr("IP или канонический CIDR", "IP or canonical CIDR") }
                                TextArea { visible: editor.advanced || editor.simpleGroup === 2; id: cidrInput; objectName: "routingCidr"; Layout.fillWidth: true; placeholderText: "192.0.2.0/24"; wrapMode: TextEdit.Wrap; selectByMouse: true }
                                SmallLabel { visible: editor.advanced; Layout.fillWidth: true; text: window.tr("По одному значению на строку. Префикс *. включает поддомены для отдельной строки.", "One value per line. Prefix a domain with *. to include its subdomains.") }
                                SettingsGroup {
                                    visible: editor.advanced || editor.transport !== undefined
                                    SmallLabel { Layout.fillWidth: true; text: window.tr("Транспорт: TCP или UDP. До 16 диапазонов портов назначения (1–65535). Активация пока недоступна.", "Transport: TCP or UDP. Up to 16 destination port ranges (1–65535). Activation is unavailable.") }
                                    TextField { id: protocolInput; objectName: "routingProtocols"; Layout.fillWidth: true; maximumLength: 7; placeholderText: "tcp,udp" }
                                    TextField { id: portInput; objectName: "routingPorts"; Layout.fillWidth: true; maximumLength: 191; placeholderText: "443,8000-8080" }
                                }
                                ChoiceBox { id: actionInput; model: ["Proxy", "Direct", "Block"] }
                                CheckBox { id: enabledInput; objectName: "routingEnabled"; checked: true; text: window.tr("Правило включено", "Rule enabled") }
                                CheckBox { id: broadInput; text: window.tr("Разрешить для всего трафика", "Confirm matching all traffic") }
                                RowLayout {
                                    ActionButton {
                                        objectName: "routingSaveRule"
                                        text: window.tr("Подтвердить", "Confirm")
                                        onClicked: {
                                            const protocols = protocolInput.text.trim()
                                            const ports = portInput.text.trim()
                                            if (protocols.length > 7 || ports.length > 191 || (protocols && !/^(tcp|udp)(,(tcp|udp))?$/.test(protocols)) || (ports && !/^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$/.test(ports))) { editor.saveError = "transport_input"; return }
                                            editor.transport = protocols || ports || editor.transport !== undefined ? {} : undefined
                                            if (protocols) editor.transport.transport_protocols = protocols.split(",")
                                            if (ports) editor.transport.destination_ports = ports.split(",").map(s => { const p = s.split("-").map(Number); return [p[0], p.length === 1 ? p[0] : p[1]] })
                                            const rules = window.state.routing.rules
                                            const id = editor.selectedId || (rules.reduce((n, r) => Math.max(n, r.id), 0) + 1)
                                            const domains = editor.values(domainInput.text).map(value => domainSubdomains.checked && !value.startsWith("*.") ? "*." + value : value)
                                            editor.saveError = ""
                                            editor.pendingRequest = window.sendRouting({command: "edit_routing", expected_revision: editor.formRevision, create: editor.selectedId === 0, confirm_broad: broadInput.checked, rule: {id: id, transport: editor.transport, platform_sources: editor.platformSources, enabled: enabledInput.checked, executables: editor.values(executableInput.text), domains: domains, destinations: editor.values(cidrInput.text), action: ["proxy", "direct", "block"][actionInput.currentIndex]}})
                                            editor.settle()
                                        }
                                    }
                                    ActionButton { text: window.tr("Как новое", "As new"); onClicked: { editor.resetPlatformSources(); editor.selectedId = 0; editor.formRevision = window.state.routing_revision; editor.saveError = "" } }
                                }
                                PlainLabel { objectName: "routingSaveError"; Layout.fillWidth: true; visible: !!editor.saveError || !!(window.routingFeedback && window.routingFeedback.error); text: window.errorText(editor.saveError || (window.routingFeedback ? window.routingFeedback.error : "")) }
                            }
                            ColumnLayout {
                                visible: routingTabs.currentIndex === 2
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                spacing: 8
                                PlainLabel { Layout.fillWidth: true; visible: !!(window.routingFeedback && window.routingFeedback.error); text: window.errorText(window.routingFeedback ? window.routingFeedback.error : "") }
                                PresetPanel {
                                    Layout.fillWidth: true
                                    Layout.minimumWidth: 0
                                    snapshot: window.state.presets || ({})
                                    routing: window.state.routing || ({})
                                    routingRevision: window.state.routing_revision
                                    language: window.language
                                    onCommand: payload => window.send(payload)
                                }
                            }
                            ColumnLayout {
                                visible: routingTabs.currentIndex === 3
                                Layout.fillWidth: true
                                Layout.minimumWidth: 0
                                spacing: 8
                                SmallLabel { objectName: "routingDiagnosticsScope"; Layout.fillWidth: true; text: window.tr("Ограниченная диагностика сохранённой ревизии ", "Limited diagnostics for saved revision ") + window.state.routing_revision + window.tr(". Отсутствие предупреждений не доказывает совместимость. Исключения LAN и других VPN применяет системный помощник, здесь они не учитываются.", ". No warnings does not prove compatibility. LAN and other VPN exceptions are applied by the system helper and are not modeled here.") }
                                SmallLabel { objectName: "routingDiagnosticsIncomplete"; Layout.fillWidth: true; visible: !!window.state.routing_diagnostics && window.state.routing_diagnostics.incomplete; text: window.state.routing_diagnostics && window.isUnsupportedSelector(window.state.routing_diagnostics.error) ? window.tr("Правило #", "Rule #") + window.state.routing_diagnostics.rule_id + window.tr(": селектор неприменим на Linux", ": selector is unsupported on Linux") : window.state.routing_diagnostics && window.state.routing_diagnostics.stale ? window.tr("Отчёт устарел: черновик изменился. Требуется актуальный снимок.", "Report is stale: the draft changed. A current snapshot is required.") : window.tr("Анализ неполный: достигнут лимит или вход не поддерживается.", "Analysis is incomplete: a limit was reached or input is unsupported.") }
                                Repeater {
                                    model: window.state.routing_diagnostics ? window.state.routing_diagnostics.warnings : []
                                    delegate: SmallLabel {
                                        required property var modelData
                                        Layout.fillWidth: true
                                        text: "#" + modelData.rule_id + " ← " + modelData.earlier + (modelData.kind === "shadowed" ? window.tr(" · условия перекрыты старшим правилом", " · conditions shadowed by an earlier rule") : window.tr(" · возможное пересечение; существование потока не доказано", " · possible overlap; existence of a flow is unproven"))
                                    }
                                }
                                TextField { id: explainTarget; objectName: "routingExplainTarget"; Layout.fillWidth: true; placeholderText: window.tr("IP или домен", "IP or domain"); maximumLength: 253 }
                                ActionButton { objectName: "routingExplainButton"; text: window.tr("Проверить правило", "Explain saved draft"); onClicked: window.sendRouting({command: "routing_explain", target: explainTarget.text}) }
                                PlainLabel {
                                    objectName: "routingExplanation"
                                    Layout.fillWidth: true
                                    property var explanation: window.state.routing_explanation
                                    visible: !!explanation && explanation.revision === window.state.routing_revision && explanation.request_id === window.routingRequestId
                                    text: !explanation ? "" : explanation.result.status === "fixture" ? window.tr("Предварительный расчёт: ", "Preliminary evaluation: ") + explanation.result.action + " · " + explanation.result.origin + (explanation.result.caveat === "local_vpn_exclusion" ? window.tr(" (если подсеть адреса маршрутизирует другой VPN, системный помощник выведет его из туннеля)", " (if another VPN routes this address's subnet, the system helper takes it out of the tunnel)") : "") : window.tr("Неизвестно: ", "Unknown: ") + (explanation.result.reason === "application_witness_missing" ? window.tr("нет подтверждённой атрибуции приложения", "no verified application attribution") : (explanation.result.reason === "dns_witness_missing" || explanation.result.reason === "dns_missing") ? window.tr("нет подтверждённых DNS-данных", "no verified DNS evidence") : window.isUnsupportedSelector(explanation.result.reason) ? window.tr("неприменимый селектор правила #", "unsupported selector in rule #") + explanation.result.rule_id : explanation.result.reason === "helper_exclusion" ? window.tr("адрес может идти мимо туннеля по исключению локальной сети или другого VPN, его применяет системный помощник", "the address may bypass the tunnel through a local network or other VPN exception applied by the system helper") : explanation.result.reason === "evaluation_rejected" ? window.tr("вход отклонён вычислителем", "input rejected by evaluator") : window.tr("причина недоступна", "reason unavailable")) + window.tr(". Это не проверка применения.", ". This does not verify application of routing.")
                                }
                                // Конец блока проверки маршрутов.
                            }
                        }
                    }
                }
            }
        }
    }

    Component {
        id: connectionPanel
        PanelScroll {
            id: connectionScroll
            ColumnLayout {
                width: connectionScroll.availableWidth; spacing: 10
                PlainLabel { text: window.tr("Подключение", "Connection"); font.pixelSize: 21; font.weight: Font.DemiBold }
                SettingsGroup {
                    RowLayout {
                        Layout.fillWidth: true
                        PlainLabel {
                            objectName: "connectionModeLabel"
                            Layout.fillWidth: true
                            wrapMode: Text.Wrap
                            text: window.tr("Системное подключение через TUN · Xray", "System connection via TUN · Xray")
                        }
                        HelpButton { explanation: window.tr("Весь трафик системы идёт через туннель. Для подключения нужен системный помощник и разрешение на изменение сети.", "All system traffic goes through the tunnel. Connecting requires the system helper and permission to change network settings.") }
                    }
                }
                SmallLabel {
                    text: window.tr("Системный помощник", "System helper")
                    color: window.mint
                    Layout.topMargin: 4
                }
                SettingsGroup {
                    SmallLabel {
                        Layout.fillWidth: true
                        text: window.mainStatusText()
                    }
                    ActionButton { objectName: "systemStateButton"; enabled: !window.state.system_busy; text: window.tr("Проверить состояние", "Check state"); onClicked: window.send({command: "system_state"}) }
                    ActionButton { objectName: "systemUnlockButton"; enabled: !!window.state.can_unlock && !window.state.system_busy && !window.state.can_stop; visible: !!window.state.can_unlock; Layout.fillWidth: true; text: window.tr("Разблокировать сеть", "Unblock network"); onClicked: window.send({command: "system_unlock"}) }
                }
                PlainLabel { Layout.fillWidth: true; visible: !!window.connectionError; color: window.warning; text: window.connectionError ? window.errorText(window.connectionError) : "" }
            }
        }
    }
    Component {
        id: schedulePanel
        ColumnLayout {
            spacing: 10
            PlainLabel { text: window.tr("Запуск", "Startup"); font.pixelSize: 19; font.weight: Font.DemiBold }
            PanelScroll {
                id: startupScroll
                Layout.fillWidth: true
                Layout.fillHeight: true
                ColumnLayout {
                    width: startupScroll.availableWidth
                    spacing: 10
                    SettingsGroup {
                        MintSwitch {
                            objectName: "autostartIntoTray"
                            enabled: window.state.ready && !window.startupPending && !window.state.preferences_warning
                            text: window.tr("Запускать при входе в систему", "Start at login")
                            checked: !!window.state.startup && window.state.startup.autostart_into_tray
                            onClicked: window.saveStartup(checked, window.state.startup.autoconnect)
                        }
                        PlainLabel { Layout.fillWidth: true; wrapMode: Text.Wrap; text: window.tr("Приложение запускается свёрнутым в трей.", "The app starts minimized to the tray.") }
                        MintSwitch {
                            objectName: "startupAutoconnect"
                            enabled: window.state.ready && !window.startupPending && !window.state.preferences_warning
                            text: window.tr("Подключаться автоматически", "Connect automatically")
                            checked: !!window.state.startup && window.state.startup.autoconnect
                            onClicked: window.saveStartup(window.state.startup.autostart_into_tray, checked)
                        }
                        PlainLabel {
                            objectName: "startupTargetLabel"
                            Layout.fillWidth: true; wrapMode: Text.Wrap
                            // Цель запоминается после любого успешного подключения, поэтому
                            // обещание подключиться при запуске зависит от переключателя.
                            text: !window.state.startup || !window.state.startup.has_target
                                ? window.tr("Подключитесь к серверу один раз — приложение запомнит его для автоподключения.", "Connect to a server once and the app remembers it for autoconnect.")
                                : window.state.startup.autoconnect
                                ? window.tr("При запуске приложение подключится к серверу, к которому вы подключались последним.", "At startup the app connects to the server you connected to last.")
                                : window.tr("Если включить, приложение при запуске подключится к серверу, к которому вы подключались последним.", "When enabled, the app connects at startup to the server you connected to last.")
                        }
                        PlainLabel {
                            Layout.fillWidth: true; wrapMode: Text.Wrap; color: window.warning
                            text: window.startupPending ? window.tr("Сохранение…", "Saving…") : window.state.startup && window.state.startup.xdg === "error" ? window.errorText("startup_xdg") : window.state.startup && window.state.startup.error ? window.errorText(window.state.startup.error) : window.state.startup && (window.state.startup.save === "durability_unknown" || window.state.startup.xdg === "durability_unknown") ? window.tr("Файл опубликован, надёжность записи неизвестна. Автоматические действия не выполняются.", "File published; durability unknown. No automatic actions performed.") : window.state.startup && window.state.startup.attempt === "blocked" ? window.tr("Автоподключение заблокировано до следующего запуска.", "Autoconnect blocked until the next launch.") : window.state.startup && window.state.startup.save === "durable" ? window.tr("Настройки сохранены", "Settings saved") : ""
                        }
                        PlainLabel { Layout.fillWidth: true; wrapMode: Text.Wrap; visible: window.connectionError === "preferences_write"; color: window.warning; text: visible ? window.errorText(window.connectionError) : "" }
                    }
                }
            }
        }
    }

    Component {
        id: appearancePanel
        ColumnLayout {
            spacing: 18
            PlainLabel { text: window.tr("Интерфейс", "Appearance"); font.pixelSize: 19; font.weight: Font.DemiBold }
            SettingsGroup {
                RowLayout {
                PlainLabel { Layout.fillWidth: true; text: window.tr("Язык", "Language") }
                ChoiceBox { objectName: "languageChoice"; model: ["Русский", "English"]; currentIndex: window.state.language === "en" ? 1 : 0; onActivated: window.send({command: "set_language", language: currentIndex === 0 ? "ru" : "en"}); Accessible.name: window.tr("Язык интерфейса", "Interface language") }
                HelpButton { explanation: window.tr("Язык меняется сразу и сохраняется для следующих запусков.", "The language changes immediately and is remembered for future launches.") }
            }
            }
            PlainLabel { objectName: "appearanceSaveError"; Layout.fillWidth: true; wrapMode: Text.Wrap; visible: window.connectionError === "preferences_write"; color: window.warning; text: visible ? window.errorText(window.connectionError) : "" }
            Item { Layout.fillHeight: true }
        }
    }
    Component {
        id: aboutPanel
        PanelScroll {
            id: aboutScroll
            ColumnLayout {
                width: aboutScroll.availableWidth
                spacing: 18
                SectionTitle { text: "yonik" }
                SmallLabel { text: window.tr("Открытый исходный код", "Open source") }
                Rectangle {
                    Layout.fillWidth: true; implicitHeight: buildDetails.implicitHeight + 32
                    color: window.surface; radius: 16
                    ColumnLayout {
                        id: buildDetails
                        anchors.fill: parent; anchors.margins: 16; spacing: 8
                        SmallLabel { text: window.tr("СБОРКА", "BUILD"); font.pixelSize: 11; font.letterSpacing: 2 }
                        PlainLabel { objectName: "buildIdLabel"; Layout.fillWidth: true; text: window.state.build_id || window.tr("Локальная сборка", "Local build"); font.pixelSize: 13; wrapMode: Text.WrapAnywhere }
                    }
                }
                RowLayout {
                    PlainLabel { Layout.fillWidth: true; text: window.tr("Закрытие и трей", "Window and tray") }
                    HelpButton { explanation: window.tr("С доступным треем закрытие скрывает окно, подключение сохраняется. Если трея нет с запуска, закрытие окна — выход с отключением; если трей пропал на время, окно остаётся открытым. «Выйти и отключиться» есть в меню трея и в настройках.", "With a tray, closing hides the window and keeps the connection. If there is no tray since launch, closing the window quits and disconnects; if the tray is gone temporarily, the window stays open. Quit and Disconnect is in the tray menu and in Settings.") }
                }
                ActionButton { objectName: "openNoticesButton"; Layout.fillWidth: true; text: window.tr("Лицензии компонентов", "Component licenses"); onClicked: noticesDialog.open() }
                ActionButton { text: window.tr("Перечитать состояние", "Reload state"); enabled: window.state.ready && !window.state.busy; onClicked: window.send({command: "reload"}) }
                Item { Layout.fillHeight: true }
            }
        }
    }
    Component {
        id: diagnosticsPanel
        ColumnLayout {
            spacing: 10
            SectionTitle { Layout.fillWidth: true; text: window.tr("Диагностика", "Diagnostics") }
            SettingsTabs {
                id: diagnosticsTabs
                pages: [
                    {id: "diagnosticsTcpTab", label: window.tr("TCP", "TCP")},
                    {id: "diagnosticsLogsTab", label: window.tr("Журнал", "Logs")}
                ]
                onCurrentIndexChanged: if (diagnosticsScroll.contentItem) diagnosticsScroll.contentItem.contentY = 0
            }
            PanelScroll {
                id: diagnosticsScroll
                Layout.fillWidth: true
                Layout.fillHeight: true
                objectName: "diagnosticsScroll"
                ColumnLayout {
                    width: diagnosticsScroll.availableWidth; spacing: 14
                    ColumnLayout {
                        visible: diagnosticsTabs.currentIndex === 0
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        spacing: 8
                        PlainLabel { Layout.fillWidth: true; visible: !!window.connectionError || !!window.parseError; color: window.warning; text: window.parseError || (window.connectionError ? window.errorText(window.connectionError) : "") }
                            Rectangle {
                                Layout.fillWidth: true
                                implicitHeight: tcpLayout.implicitHeight + 24
                                color: "#1a1720"
                                border.color: "#36303f"
                                radius: 6
                                ColumnLayout {
                                    id: tcpLayout
                                    anchors.fill: parent
                                    anchors.margins: 12
                                    spacing: 5
                                    RowLayout {
                                        Layout.fillWidth: true
                                        PlainLabel {
                                            Layout.fillWidth: true
                                            text: "TCP"
                                            font.weight: Font.DemiBold
                                        }
                                        // Сокеты GUI без метки обхода во время сессии идут в системный TUN.
                                        HelpButton { explanation: (window.state.can_stop
                                            ? window.tr("Три TCP-пробы через текущее подключение: задержка других серверов включает путь через текущий сервер. Не проверяет HTTPS, авторизацию или скорость. DNS и TCP вместе — до 5 секунд. После смены сети повторите проверку.", "Three TCP samples through the current connection: latency to other servers includes the path through the current server. Does not check HTTPS, authentication or throughput. DNS and TCP together take up to 5 seconds. Rerun after network changes.")
                                            : window.tr("Три прямые TCP-пробы через обычную сеть. Не проверяет HTTPS, авторизацию или скорость. DNS и TCP вместе — до 5 секунд. После смены сети повторите проверку.", "Three direct TCP samples over the regular network. Does not check HTTPS, authentication or throughput. DNS and TCP together take up to 5 seconds. Rerun after network changes.")) + "\n" + window.networkObservationText() }
                                    }
                                    SmallLabel {
                                        objectName: "tcpRouteNote"
                                        Layout.fillWidth: true
                                        visible: !!window.state.can_stop
                                        text: window.tr("Подключение активно: пробы других серверов идут через него, а не напрямую.", "Connection is active: samples to other servers go through it, not directly.")
                                        wrapMode: Text.Wrap
                                    }
                                    RowLayout {
                                        Layout.fillWidth: true
                                        ActionButton {
                                            objectName: "tcpCheckButton"
                                            text: window.tr("Проверить TCP", "Check TCP")
                                            enabled: !window.fullProfileSelected && window.state.ready && window.state.selected_profile !== null && !window.state.busy && !window.state.tcp_busy
                                            onClicked: window.send({command: "check_tcp"})
                                        }
                                        ActionButton {
                                            objectName: "tcpCancelButton"
                                            visible: !!window.state.tcp_busy
                                            text: window.tr("Отменить", "Cancel")
                                            enabled: !!window.state.tcp_busy
                                            onClicked: window.send({command: "cancel_tcp"})
                                        }
                                    }
                                    RowLayout {
                                        Layout.fillWidth: true
                                        ActionButton {
                                            objectName: "batchCheckButton"
                                            text: window.tr("Проверить источник", "Check source")
                                            enabled: window.state.ready && window.state.source_id !== null && !window.state.busy && !(window.state.batch && window.state.batch.busy)
                                            onClicked: window.send({command: "check_batch"})
                                        }
                                        ActionButton {
                                            objectName: "batchCancelButton"
                                            text: window.tr("Отменить серию", "Cancel batch")
                                            visible: !!window.state.batch && window.state.batch.busy
                                            onClicked: window.send({command: "cancel_batch"})
                                        }
                                    }
                                    SmallLabel {
                                        objectName: "batchProgress"
                                        Layout.fillWidth: true
                                        text: window.state.batch ? (window.state.batch.invalidated ? window.tr("Результаты устарели", "Results invalidated") : window.state.batch.completed + " / " + window.state.batch.total + (window.state.batch.cancelled ? window.tr(" · отменено", " · cancelled") : "")) : ""
                                    }
                                    Repeater {
                                        model: window.state.batch ? window.state.batch.rows : []
                                        delegate: SmallLabel {
                                            required property var modelData
                                            Layout.fillWidth: true
                                            text: modelData.name + " · " + modelData.host + ":" + modelData.port + " · " + window.tcpStatusText(modelData.status) + (modelData.connect_ms !== null ? " · " + modelData.connect_ms + " ms" : "")
                                            wrapMode: Text.Wrap
                                        }
                                    }
                                    RowLayout {
                                        visible: !!window.state.batch && window.state.batch.completed > 32
                                        ActionButton {
                                            text: "←"
                                            enabled: window.state.batch && window.state.batch.offset > 0
                                            onClicked: window.send({command: "batch_page", offset: Math.max(0, window.state.batch.offset - 32)})
                                        }
                                        ActionButton {
                                            text: "→"
                                            enabled: window.state.batch && window.state.batch.offset + 32 < window.state.batch.completed
                                            onClicked: window.send({command: "batch_page", offset: window.state.batch.offset + 32})
                                        }
                                    }
                                    SmallLabel {
                                        Layout.fillWidth: true
                                        visible: !!window.state.tcp_busy
                                        text: window.tr("Проверяется: ", "Checking: ") + (window.state.tcp_name || "")
                                        maximumLineCount: 2
                                        elide: Text.ElideRight
                                    }
                                    PlainLabel {
                                        Layout.fillWidth: true
                                        visible: !!window.state.tcp_result
                                        text: window.state.tcp_result ? window.tcpStatusText(window.state.tcp_result.status) : ""
                                        font.weight: Font.Medium
                                    }
                                    SmallLabel {
                                        Layout.fillWidth: true
                                        visible: !!window.state.tcp_result
                                        text: window.tcpEndpointText(window.state.tcp_result)
                                        maximumLineCount: 2
                                        elide: Text.ElideRight
                                    }
                                    SmallLabel {
                                        Layout.fillWidth: true
                                        visible: !!window.state.tcp_result
                                        text: window.tcpTimingText(window.state.tcp_result)
                                    }
                                    SmallLabel {
                                        Layout.fillWidth: true
                                        visible: !!window.state.tcp_result
                                        text: window.tcpCheckedAtText(window.state.tcp_result)
                                    }
                                    PlainLabel {
                                        Layout.fillWidth: true
                                        visible: !!window.state.tcp_invalidated
                                        text: window.tr("Обнаружено изменение сети: TCP-проверка отменена, прежний результат сброшен. Запустите проверку заново вручную.", "A network change was detected: the TCP check was cancelled and the previous result cleared. Run a new check manually.")
                                    }
                                    SmallLabel {
                                        Layout.fillWidth: true
                                        visible: !!window.state.tcp_result && !window.state.tcp_result.network_observed
                                        text: window.tr("Во время TCP-проверки наблюдение за изменениями сети было неполным. Её результат относится к моменту проверки.", "Network change monitoring was incomplete during the TCP check. Its result applies to the time of the check.")
                                    }

                                }
                            }
                    }
                    ColumnLayout {
                        visible: diagnosticsTabs.currentIndex === 1
                        Layout.fillWidth: true
                        Layout.minimumWidth: 0
                        spacing: 8
                        LogsView { Layout.fillWidth: true; backend: window.backendForDiagnostics; english: window.state.language === "en"; response: window.state.logs || null }
                        DiagnosticsExport { Layout.fillWidth: true; backend: window.backendForDiagnostics; english: window.state.language === "en" }
                    }
                    Item { Layout.preferredHeight: 12 }
                }
            }
        }
    }

    Timer { id: importNoticeTimer; interval: 4500; onTriggered: window.importNotice = "" }
    Timer { id: searchDelay; interval: 200; repeat: false; onTriggered: { if (!window.state.busy) window.query(0) } }
    DarkDialog {
        id: noticesDialog
        anchors.centerIn: parent
        width: Math.min(window.width - 28, 570)
        height: Math.min(window.height - 48, 620)
        title: window.tr("Лицензии компонентов", "Component licenses")
        modal: true
        closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside
        contentItem: NoticesView { english: window.language === "en" }
    }
    DarkDialog {
        id: subscriptionOptionsDialog
        objectName: "subscriptionOptionsDialog"
        width: Math.min(window.width - 28, 420)
        anchors.centerIn: parent
        modal: true
        title: window.state.source_id === null ? window.tr("Импорт", "Import") : window.tr("Параметры подписки", "Subscription settings")
        closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside
        contentItem: ColumnLayout {
            spacing: 8
            SmallLabel {
                visible: window.state.source_id !== null
                Layout.fillWidth: true
                text: overviewSources.displayText
                color: window.mint
            }
            SettingsGroup {
                visible: window.state.source_id !== null
                RowLayout {
                    Layout.fillWidth: true
                    MintSwitch {
                        objectName: "subscriptionHwidChoice"
                        Layout.fillWidth: true
                        text: window.tr("Отправлять ID устройства", "Send device ID")
                        checked: window.state.source_hwid_enabled === true
                        enabled: window.state.ready && window.state.source_local === false && !window.state.busy && !window.state.pending
                        onToggled: {
                            subscriptionOptionsDialog.close()
                            window.send({command: "set_source_hwid", enabled: checked})
                        }
                    }
                    HelpButton { explanation: window.tr("Передаёт провайдеру случайный постоянный ID. Данные устройства не передаются.", "Sends a random persistent ID. Hardware details are not sent.") }
                }
                Divider {}
                ActionButton {
                    objectName: "renameSourceButton"
                    Layout.fillWidth: true
                    text: window.tr("Переименовать", "Rename")
                    enabled: !window.state.busy && !window.state.pending
                    onClicked: {
                        renameInput.text = window.state.source_name || overviewSources.currentText
                        renameDialog.sourceId = window.state.source_id
                        renameDialog.open()
                    }
                }
                ActionButton {
                    objectName: "deleteSourceButton"
                    Layout.fillWidth: true
                    text: window.tr("Удалить подписку", "Delete subscription")
                    enabled: !window.state.busy && !window.state.pending
                    onClicked: {
                        deleteDialog.sourceId = window.state.source_id
                        deleteDialog.sourceName = window.state.source_name || overviewSources.currentText
                        deleteDialog.open()
                    }
                }
            }
            SmallLabel { visible: window.state.source_id !== null; text: window.tr("Импорт", "Import") }
            ActionButton { objectName: "configImportAction"; Layout.fillWidth: true; text: window.tr("Импорт конфигурации", "Import configuration"); enabled: window.editable; onClicked: { subscriptionOptionsDialog.close(); configImportDialog.open() } }
            ActionButton { objectName: "manualEntryButton"; Layout.fillWidth: true; text: window.tr("Добавить сервер вручную", "Add a server manually"); enabled: window.editable; onClicked: { subscriptionOptionsDialog.close(); manualEntry.open() } }
            ActionButton { objectName: "localSubscriptionAction"; Layout.fillWidth: true; text: window.tr("Подписка из локальной сети", "Local-network subscription"); enabled: !window.state.busy; onClicked: { subscriptionOptionsDialog.close(); window.openAdd(true) } }
            ActionButton { objectName: "closeSourceOptionsButton"; Layout.alignment: Qt.AlignRight; text: window.tr("Готово", "Done"); onClicked: subscriptionOptionsDialog.close() }
        }
    }
    DarkDialog {
        id: renameDialog
        objectName: "renameSourceDialog"
        property var sourceId: null
        modal: true; anchors.centerIn: parent; width: Math.min(window.width - 32, 440)
        title: window.tr("Название подписки", "Subscription name")
        closePolicy: Popup.CloseOnEscape
        onClosed: renameInput.clear()
        contentItem: ColumnLayout {
            TextField { id: renameInput; objectName: "renameSourceInput"; Layout.fillWidth: true; maximumLength: 128; selectByMouse: true; Accessible.name: window.tr("Название подписки", "Subscription name") }
            RowLayout {
                ActionButton { objectName: "renameSourceCancelButton"; text: window.tr("Отмена", "Cancel"); onClicked: renameDialog.close() }
                ActionButton { objectName: "renameSourceConfirmButton"; text: window.tr("Сохранить", "Save"); enabled: renameInput.text.trim().length > 0 && !window.state.busy; onClicked: { window.send({command: "rename_source", id: renameDialog.sourceId, name: renameInput.text.trim()}); renameDialog.close() } }
            }
        }
    }
    DarkDialog {
        id: deleteDialog
        objectName: "deleteSourceDialog"
        property var sourceId: null
        property string sourceName: ""
        modal: true; anchors.centerIn: parent; width: Math.min(window.width - 32, 440)
        title: window.tr("Удалить подписку?", "Delete subscription?")
        closePolicy: Popup.CloseOnEscape
        contentItem: ColumnLayout {
            PlainLabel { Layout.fillWidth: true; text: deleteDialog.sourceName; font.bold: true }
            SmallLabel { Layout.fillWidth: true; text: window.tr("Подписка и её серверы будут удалены с этого устройства. Для повторного добавления понадобится ссылка.", "This subscription and its servers will be removed from this device. You will need its link to add it again.") }
            RowLayout {
                ActionButton { objectName: "deleteSourceCancelButton"; text: window.tr("Отмена", "Cancel"); onClicked: deleteDialog.close() }
                ActionButton { objectName: "deleteSourceConfirmButton"; text: window.tr("Удалить", "Delete"); enabled: !window.state.busy; onClicked: { window.desiredProfileId = null; window.desiredSourceId = null; window.send({command: "delete_source", id: deleteDialog.sourceId}); deleteDialog.close(); subscriptionOptionsDialog.close() } }
            }
        }
    }
    DarkDialog {
        id: addDialog
        objectName: "addSourceDialog"
        anchors.centerIn: parent
        width: Math.min(window.width - 32, 470)
        modal: true
        property bool localNetwork: false
        title: localNetwork ? window.tr("Подписка из локальной сети", "Local-network subscription")
                            : window.tr("Добавить подписку", "Add subscription")
        closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside
        onClosed: {
            sourceName.clear()
            sourceUrl.clear()
        }
        onOpened: sourceName.forceActiveFocus()

        contentItem: PanelScroll {
            id: addScroll
            implicitHeight: Math.min(addContent.implicitHeight, window.height - 125)
            ColumnLayout {
                id: addContent
                width: addScroll.availableWidth
                spacing: 8

                PlainLabel {
                    text: window.tr("Название", "Name")
                    font.weight: Font.DemiBold
                }
                TextField {
                    id: sourceName
                    objectName: "sourceNameInput"
                    Layout.fillWidth: true
                    implicitHeight: 42
                    maximumLength: 128
                    placeholderText: window.tr("Необязательно", "Optional")
                    selectByMouse: true
                    Accessible.name: window.tr("Название подписки (необязательно)", "Subscription name (optional)")
                    background: Rectangle { color: window.color; radius: 10; border.color: sourceName.activeFocus ? window.accent : window.line }
                    onAccepted: sourceUrl.forceActiveFocus()
                }
                PlainLabel {
                    Layout.topMargin: 4
                    text: window.tr("Ссылка подписки", "Subscription URL")
                    font.weight: Font.DemiBold
                }
                Rectangle {
                    Layout.fillWidth: true
                    implicitHeight: 46
                    radius: 10
                    color: window.color
                    border.color: sourceUrl.activeFocus ? window.accent : window.line
                    RowLayout {
                        anchors.fill: parent
                        anchors.margins: 4
                        spacing: 4
                        TextField {
                            id: sourceUrl
                            objectName: "sourceUrlInput"
                            Layout.fillWidth: true
                            maximumLength: 8192
                            placeholderText: "https://…"
                            selectByMouse: true
                            inputMethodHints: Qt.ImhUrlCharactersOnly | Qt.ImhNoPredictiveText | Qt.ImhSensitiveData
                            Accessible.name: window.tr("Ссылка подписки", "Subscription URL")
                            background: Item {}
                            onAccepted: if (sourceAddConfirm.enabled) sourceAddConfirm.clicked()
                        }
                        ActionButton {
                            objectName: "pasteSourceButton"
                            text: window.tr("Вставить", "Paste")
                            implicitHeight: 34
                            leftPadding: 9
                            rightPadding: 9
                            enabled: sourceUrl.canPaste
                            onClicked: {
                                sourceUrl.selectAll()
                                sourceUrl.paste()
                                sourceUrl.forceActiveFocus()
                                sourceUrl.cursorPosition = 0
                            }
                        }
                    }
                }
                Divider { Layout.topMargin: 4 }
                Flow {
                    Layout.fillWidth: true
                    layoutDirection: Qt.RightToLeft
                    spacing: 8
                    ActionButton {
                        id: sourceAddConfirm
                        objectName: "sourceAddConfirmButton"
                        text: window.tr("Импортировать", "Import")
                        highlighted: true
                        enabled: window.state.ready && sourceUrl.text.trim().length > 0 && !window.state.busy && !window.state.pending
                        onClicked: {
                            window.localImportSaving = false
                            window.desiredSourceId = null
                            window.desiredProfileId = null
                            window.importNotice = ""
                            window.subscriptionImportPreviousSource = window.state.source_id
                            window.subscriptionImport = true
                            searchDelay.stop()
                            window.searchQueued = false
                            window.page = 1
                            window.send({command: "import_source", name: sourceName.text.trim() || window.tr("Подписка", "Subscription"), url: sourceUrl.text.trim(), local_exception: addDialog.localNetwork, hwid_enabled: false, route: "direct"})
                            sourceUrl.clear()
                            addDialog.close()
                        }
                    }
                }
            }
        }
    }
    DarkDialog {
        id: configImportDialog
        objectName: "configurationImportDialog"
        title: window.tr("Импорт конфигурации", "Import configuration")
        anchors.centerIn: parent
        width: Math.min(window.width - 32, 470)
        modal: true
        closePolicy: Popup.CloseOnEscape | Popup.CloseOnPressOutside
        onClosed: { localImportText.clear(); localImportLimit.visible = false }
        contentItem: ColumnLayout {
            spacing: 10
            TextArea {
                id: localImportText
                objectName: "localImportTextInput"
                Layout.fillWidth: true
                Layout.preferredHeight: 116
                placeholderText: window.tr("Вставьте текст конфигурации", "Paste configuration text")
                wrapMode: TextEdit.Wrap
                selectByMouse: true
                inputMethodHints: Qt.ImhSensitiveData | Qt.ImhNoPredictiveText
                Accessible.name: window.tr("Текст конфигурации", "Configuration text")
                onTextChanged: if (length > 1048576) { clear(); localImportLimit.visible = true }
            }
            SmallLabel {
                id: localImportLimit
                Layout.fillWidth: true
                visible: false
                color: window.warning
                text: window.tr("Текст слишком длинный. Выберите файл размером до 8 МиБ.", "Text too long. Choose a file up to 8 MiB.")
            }
            Flow {
                Layout.fillWidth: true
                spacing: 8
                ActionButton {
                    objectName: "importTextButton"
                    text: window.tr("Импортировать текст", "Import text")
                    highlighted: true
                    enabled: window.editable && !window.state.pending && localImportText.length > 0
                    onClicked: window.submitLocalImport({command: "import_text", name: window.tr("Локальный импорт", "Local import"), text: localImportText.text})
                }
                ActionButton { objectName: "importFileButton"; text: window.tr("Выбрать файл…", "Choose file…"); enabled: window.editable && !window.state.pending; onClicked: localImportFile.open() }
            }
            // Профили сохраняются сразу после импорта, поэтому резервная копия создаётся до него.
            SmallLabel { Layout.fillWidth: true; text: window.tr("Перед первым сохранением создайте зашифрованную резервную копию. Исходник сохраняется зашифрованным без изменений.", "Create an encrypted backup before the first save. The original input is stored encrypted without changes.") }
            ActionButton { objectName: "localImportBackupButton"; enabled: !window.state.busy && window.state.ready && !window.state.pending; text: window.tr("Создать резервную копию…", "Create backup…"); onClicked: { window.importBackupRetry = false; localBackupFile.open() } }
            ActionButton { objectName: "localImportBackupCancelButton"; visible: window.localBackupAck !== null && window.state.busy; enabled: window.localBackupAck !== null && window.localBackupAck.phase !== "cancelling"; text: window.tr("Отменить резервную копию", "Cancel backup"); onClicked: window.send({command: "maintenance_cancel", request_id: window.localBackupAck.request_id}) }
            PlainLabel { objectName: "localImportBackupFeedback"; Layout.fillWidth: true; visible: window.localBackupAck !== null; text: window.localBackupAck === null ? "" : window.localBackupAck.phase === "complete" ? window.tr("Резервная копия готова. Можно импортировать профили.", "Backup ready. You can import profiles.") : window.localBackupAck.error ? window.errorText(window.localBackupAck.error) : window.tr("Подготовка резервной копии…", "Preparing backup…") }
        }
    }
    ManualEntry {
        id: manualEntry
        english: window.language === "en"
        onSubmitted: function(name, text) { window.submitLocalImport({command: "import_text", name: name, text: text}) }
    }
    FileDialog {
        id: localImportFile; objectName: "localImportFileDialog"
        fileMode: FileDialog.OpenFile
        options: FileDialog.DontResolveSymlinks
        title: window.tr("Импорт конфигурации до 8 MiB", "Import configuration up to 8 MiB")
        onAccepted: {
            const url = selectedFile.toString()
            if (!url.startsWith("file:///")) return
            window.submitLocalImport({command: "import_file", name: window.tr("Локальный импорт", "Local import"), path: decodeURIComponent(url.substring(7))})
        }
    }
    FileDialog {
        id: localBackupFile; objectName: "localImportBackupDialog"
        fileMode: FileDialog.SaveFile
        title: window.tr("Резервная копия в новом файле приватного каталога", "Backup in a new file in a private directory")
        onAccepted: {
            const url = selectedFile.toString()
            if (!url.startsWith("file:///")) return
            window.maintenanceRequestSequence += 1
            window.localBackupRequestId = window.maintenanceRequestSequence
            window.send({command: "maintenance_start", request_id: window.maintenanceRequestSequence, operation: "backup", destination: decodeURIComponent(url.substring(7)), revision: window.state.revision || 0})
        }
    }
}
