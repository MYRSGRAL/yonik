#include "application.h"
#include "p01_build_guard.h"
#include "ui_smoke.h"
#include "yonik-desktop/src/bridge.cxxqt.h"
#if YONIK_P01_TEST_SUPPORT
#include "p01_observer.h"
#endif

#include <QApplication>
#include <QClipboard>
#include <QCloseEvent>
#include <QCryptographicHash>
#include <QDir>
#include <QDBusConnection>
#include <QDBusServiceWatcher>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusVariant>
#include <QFileInfo>
#include <QFile>
#include <QIcon>
#include <QJsonDocument>
#include <QJsonArray>
#include <QJsonObject>
#include <QImage>
#include <QPainter>
#include <QPixmap>
#include <QMenu>
#include <QLocalServer>
#include <QLocalSocket>
#include <QLockFile>
#include <QPointer>
#include <QQmlApplicationEngine>
#include <QQuickWindow>
#include <QSystemTrayIcon>
#include <QStandardPaths>
#include <QTimer>
#include <QUrl>
#include <QWindow>
#include <array>
#include <memory>
#include <functional>
#include <unistd.h>

namespace yonik {
void copy_diagnostic_metadata(const QString& value)
{
    QGuiApplication::clipboard()->setText(value, QClipboard::Clipboard);
}

// Значок трея: индекс в кэше совпадает со значением.
enum class TrayIcon : std::size_t { Connected, Failed, Attention, Disconnected, Pending, Count };

struct TrayState {
    // Стабильный ключ для smoke trace; текст в trace не попадает.
    const char* key;
    TrayIcon icon;
    QString text;
};

// Трей показывает тот же статус, что главный экран: ключ `display_status`
// вычисляет backend (connectivity.rs, ADR-021), тексты совпадают со
// statusText() в Main.qml (тест `окно_и_трей_показывают_одинаковый_статус`).
// «Подключено» — только после успешной проверки связности туннеля.
TrayState trayState(const QJsonObject& snapshot, bool english)
{
    const auto status = snapshot.value(QStringLiteral("display_status")).toString();
    if (status == QStringLiteral("connected"))
        return {"connected", TrayIcon::Connected,
            english ? QStringLiteral("Connected") : QStringLiteral("Подключено")};
    if (status == QStringLiteral("checking"))
        return {"pending", TrayIcon::Pending,
            english ? QStringLiteral("Checking connection…") : QStringLiteral("Проверка соединения…")};
    if (status == QStringLiteral("no_internet"))
        return {"attention", TrayIcon::Attention,
            english ? QStringLiteral("Connected, but websites do not open") : QStringLiteral("Подключено, но сайты не открываются")};
    // Блокировка kill switch без сессии (обрыв, сбой Unlock, прошлый запуск):
    // сеть закрыта, это не подключение и не отключение (ADR-018).
    if (status == QStringLiteral("network_blocked"))
        return {"attention", TrayIcon::Attention,
            english ? QStringLiteral("Network blocked") : QStringLiteral("Сеть заблокирована")};
    if (status == QStringLiteral("recovery_required"))
        return {"attention", TrayIcon::Attention,
            english ? QStringLiteral("Network recovery required") : QStringLiteral("Требуется восстановление сети")};
    if (status == QStringLiteral("rules_verified"))
        return {"attention", TrayIcon::Attention,
            english ? QStringLiteral("Rules verified; connectivity unverified") : QStringLiteral("Правила подтверждены; доступ не подтверждён")};
    // Пустой ключ — снимка backend ещё нет, как `initializing` в Main.qml.
    if (status.isEmpty() || status == QStringLiteral("initializing"))
        return {"pending", TrayIcon::Pending,
            english ? QStringLiteral("Initializing…") : QStringLiteral("Инициализация…")};
    if (status == QStringLiteral("preparing"))
        return {"pending", TrayIcon::Pending,
            english ? QStringLiteral("Preparing…") : QStringLiteral("Подготовка…")};
    if (status == QStringLiteral("stopping"))
        return {"pending", TrayIcon::Pending,
            english ? QStringLiteral("Stopping…") : QStringLiteral("Отключение…")};
    if (status == QStringLiteral("unknown"))
        return {"unknown", TrayIcon::Pending,
            english ? QStringLiteral("Network state unknown") : QStringLiteral("Состояние сети неизвестно")};
    // Неудачное подключение возвращает сеть в обычное состояние, но причина видна.
    if (status == QStringLiteral("error"))
        return {"error", TrayIcon::Failed,
            english ? QStringLiteral("Connection error") : QStringLiteral("Ошибка подключения")};
    if (status == QStringLiteral("disconnected"))
        return {"disconnected", TrayIcon::Disconnected,
            english ? QStringLiteral("Disconnected") : QStringLiteral("Отключено")};
    // `unavailable` и незнакомый ключ: нейтральное состояние без успеха.
    return {"unknown", TrayIcon::Pending,
        english ? QStringLiteral("State unavailable") : QStringLiteral("Состояние недоступно")};
}

QIcon statusIcon(TrayIcon kind)
{
    static const QIcon brand(QStringLiteral(":/icons/yonik.svg"));
    const bool connected = kind == TrayIcon::Connected;
    const bool failed = kind == TrayIcon::Failed;
    const bool limited = kind == TrayIcon::Attention;
    const auto variant = static_cast<std::size_t>(kind);
    // Все вызовы идут из GUI thread; повторный snapshot не перерисовывает семь размеров.
    static std::array<QIcon, static_cast<std::size_t>(TrayIcon::Count)> cache;
    if (!cache[variant].isNull()) return cache[variant];
    QIcon icon;
    for (const int size : {16, 22, 24, 32, 48, 64, 128}) {
        QPixmap pixels(size, size);
        pixels.fill(Qt::transparent);
        QPainter painter(&pixels);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.scale(size / 32.0, size / 32.0);
        painter.drawPixmap(QRect(0, 0, 32, 32), brand.pixmap(size, size));
        // Статус остаётся различимым, а основной знак сохраняет узнаваемость в трее.
        painter.translate(18, 18);
        painter.scale(14.0 / 32.0, 14.0 / 32.0);
        painter.setPen(Qt::NoPen);
        painter.setBrush(connected ? QColor("#376b51") : failed ? QColor("#a83835")
                         : limited ? QColor("#8f630b") : QColor("#58645d"));
        painter.drawRoundedRect(QRectF(2, 2, 28, 28), 6, 6);
        painter.setPen(QPen(Qt::white, 3, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        if (connected) {
            painter.drawLine(QPointF(8, 16), QPointF(14, 22));
            painter.drawLine(QPointF(14, 22), QPointF(24, 10));
        } else if (failed) {
            painter.drawLine(QPointF(10, 10), QPointF(22, 22));
            painter.drawLine(QPointF(10, 22), QPointF(22, 10));
        } else if (limited) {
            painter.drawLine(QPointF(16, 8), QPointF(16, 18));
            painter.drawPoint(QPointF(16, 24));
        } else if (kind == TrayIcon::Disconnected) {
            painter.drawLine(QPointF(9, 16), QPointF(23, 16));
        } else {
            for (int x : {9, 16, 23}) painter.drawPoint(QPointF(x, 16));
        }
        painter.end();
        icon.addPixmap(pixels);
    }
    cache[variant] = icon;
    return icon;
}

void captureWindow(QWindow* window, const QString& path, std::function<void(bool)> completed)
{
    qWarning("yonik smoke: capturing own window after a frame");
    auto* quick = qobject_cast<QQuickWindow*>(window);
    if (!quick) {
        qWarning("yonik smoke: root is not QQuickWindow");
        completed(false);
        return;
    }
    const auto connection = std::make_shared<QMetaObject::Connection>();
    const auto captured = std::make_shared<bool>(false);
    *connection = QObject::connect(quick, &QQuickWindow::frameSwapped, quick,
        [quick, path, connection, captured, completed = std::move(completed)] {
            if (*captured) return;
            *captured = true;
            QObject::disconnect(*connection);
            const auto image = quick->grabWindow();
            const bool saved = !image.isNull() && image.save(path, "PNG");
            if (!saved) qWarning("yonik smoke: own-window capture failed");
            completed(saved);
        }, Qt::QueuedConnection);
    quick->update();
}

class CloseHandler final : public QObject {
public:
    CloseHandler(QWindow& window, DesktopBridge& bridge, const bool& cleanupConfirmed, bool& traySeen)
        : window_(window), bridge_(bridge), cleanupConfirmed_(cleanupConfirmed), traySeen_(traySeen) {}

protected:
    bool eventFilter(QObject* object, QEvent* event) override
    {
        if (event->type() == QEvent::Quit && !cleanupConfirmed_) {
            event->ignore();
            bridge_.shutdown();
            return true;
        }
        if (object == &window_ && event->type() == QEvent::Close) {
            static_cast<QCloseEvent*>(event)->ignore();
            if (QSystemTrayIcon::isSystemTrayAvailable()) {
                traySeen_ = true;
                window_.hide();
            } else if (traySeen_) {
                // Трей был в этом сеансе и пропал временно (перезапуск plasmashell):
                // закрытие задумано как сворачивание, а не отключение. Снимать
                // блокировку по транзиентному состоянию оболочки нельзя: окно
                // остаётся открытым до возвращения трея, выход — в настройках (T20).
                window_.show();
                window_.raise();
                window_.requestActivate();
            } else {
                // Трея не было с запуска (GNOME без AppIndicator): скрытое окно
                // нельзя вернуть, а игнорировать закрытие нельзя — закрытие окна
                // — «Выйти и отключиться» (Stop, затем Unlock, ADR-018). Окно
                // остаётся видимым до closed: несостоявшийся выход показывает
                // причину в нём же.
                bridge_.shutdown();
            }
            return true;
        }
        return false;
    }

private:
    QWindow& window_;
    DesktopBridge& bridge_;
    const bool& cleanupConfirmed_;
    // Трей был доступен хотя бы раз за сеанс: отличает временную потерю
    // tray-host от рабочего стола без трея.
    bool& traySeen_;
};

int run_application(const QString& dataDir, bool smokeTest, const QString& screenshot,
                    const QString& script, const QString& trace)
{
    // Qt хранит argv до разрушения QApplication.
    int argc = 1;
    char name[] = "yonik-desktop";
    char* argv[] = {name, nullptr};
    // Независимая от desktop-темы палитра; явный выбор пользователя сохраняется.
    if (qEnvironmentVariableIsEmpty("QT_QUICK_CONTROLS_STYLE")) {
        qputenv("QT_QUICK_CONTROLS_STYLE", QByteArrayLiteral("Basic"));
    }
    QApplication application(argc, argv);
    application.setApplicationName(QStringLiteral("yonik"));
    application.setDesktopFileName(QStringLiteral("cloud.highpriority.yonik.local"));
    application.setWindowIcon(QIcon(QStringLiteral(":/icons/yonik.svg")));
    application.setOrganizationDomain(QStringLiteral("highpriority.cloud"));
    const auto runtime = QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation);
    const QFileInfo runtimeInfo(runtime);
    if (runtime.isEmpty() || !runtimeInfo.isDir() || runtimeInfo.ownerId() != geteuid()
        || (runtimeInfo.permissions() & (QFile::ReadGroup | QFile::WriteGroup | QFile::ExeGroup
            | QFile::ReadOther | QFile::WriteOther | QFile::ExeOther))) {
        return 1;
    }
    const auto key = QString::fromLatin1(QCryptographicHash::hash(
        dataDir.toUtf8(), QCryptographicHash::Sha256).toHex());
    // Общий lock с прежними версиями защищает тот же каталог данных.
    const auto socketPath = QDir(runtime).filePath(QStringLiteral("tofu-") + key);
    QLockFile instanceLock(socketPath + QStringLiteral(".lock"));
    instanceLock.setStaleLockTime(0);
    if (!instanceLock.tryLock(0)) {
        const QFileInfo socketInfo(socketPath);
        if (!socketInfo.exists() || socketInfo.ownerId() != geteuid()) {
            return 1;
        }
        QLocalSocket connection;
        connection.connectToServer(socketPath);
        if (!connection.waitForConnected(1000)) {
            return 1;
        }
        connection.write("show\n", 5);
        if (!connection.waitForBytesWritten(1000) || !connection.waitForReadyRead(1000)) {
            return 1;
        }
        return connection.read(4) == QByteArrayLiteral("ok\n") ? 0 : 1;
    }
    // Lock принадлежит текущему процессу; удаляем только оставшийся сокет того же UID.
    const QFileInfo socketInfo(socketPath);
    if (socketInfo.exists()
        && (socketInfo.ownerId() != geteuid() || !QLocalServer::removeServer(socketPath))) {
        return 1;
    }
    QLocalServer server;
    server.setMaxPendingConnections(8);
    server.setSocketOptions(QLocalServer::UserAccessOption);
    if (!server.listen(socketPath)) {
        return 1;
    }
    QJsonArray steps;
    if (smokeTest && !script.isEmpty()) {
        QFile scriptFile(script);
        if (!scriptFile.open(QIODevice::ReadOnly) || scriptFile.size() > 65536) {
            return 2;
        }
        const auto document = QJsonDocument::fromJson(scriptFile.readAll());
        if (!document.isObject() || !document.object().value(QStringLiteral("steps")).isArray()) {
            return 2;
        }
        steps = document.object().value(QStringLiteral("steps")).toArray();
        if (steps.size() > 256) {
            return 2;
        }
    }
    QFile traceFile(trace);
    if (smokeTest && !trace.isEmpty() && !traceFile.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return 2;
    }
    qsizetype stepIndex = 0;
    bool smokeFailed = false;
    bool stepDispatchPending = false;
    QQmlApplicationEngine engine;
    engine.load(QUrl(QStringLiteral("qrc:/qt/qml/cloud/highpriority/yonik/qml/Main.qml")));
    if (engine.rootObjects().isEmpty()) {
        return 1;
    }
    auto* window = qobject_cast<QWindow*>(engine.rootObjects().first());
    auto* bridge = engine.rootObjects().first()->findChild<DesktopBridge*>();
    if (!window || !bridge) {
        return 1;
    }
    // Все Qt-объекты живут в GUI-потоке и уничтожаются до QApplication через RAII.
    application.setQuitOnLastWindowClosed(false);
    QMenu menu;
    auto* showAction = menu.addAction(QStringLiteral("Открыть yonik"));
    auto* connectAction = menu.addAction(QStringLiteral("Подключить"));
    auto* stopAction = menu.addAction(QStringLiteral("Отключить"));
    auto* quitAction = menu.addAction(QStringLiteral("Выйти и отключиться"));
    auto* statusAction = new QAction(QStringLiteral("Отключено"), &menu);
    menu.insertAction(showAction, statusAction);
    statusAction->setEnabled(false);
    QSystemTrayIcon tray(statusIcon(TrayIcon::Disconnected));
    const auto updateTrayLabels = [window, bridge, &tray, statusAction, showAction, connectAction, stopAction, quitAction] {
        const bool english = window->property("language").toString() == QStringLiteral("en");
        const auto snapshot = QJsonDocument::fromJson(bridge->getSnapshot_json().toUtf8()).object();
        const auto state = trayState(snapshot, english);
        const auto& stateText = state.text;
        statusAction->setText(stateText);
        const auto name = snapshot.value(QStringLiteral("active_name")).toString().left(80).toHtmlEscaped();
        const auto engineName = snapshot.value(QStringLiteral("active_engine")).toString().toHtmlEscaped();
        tray.setToolTip(QStringLiteral("<b>yonik</b><br/>") + stateText.toHtmlEscaped()
            + (name.isEmpty() ? QString() : QStringLiteral("<br/>") + name + QStringLiteral(" · ") + engineName));
        tray.setIcon(statusIcon(state.icon));
        showAction->setText(english ? QStringLiteral("Open yonik") : QStringLiteral("Открыть yonik"));
        connectAction->setText(english ? QStringLiteral("Connect") : QStringLiteral("Подключить"));
        stopAction->setText(english ? QStringLiteral("Disconnect") : QStringLiteral("Отключить"));
        quitAction->setText(english ? QStringLiteral("Quit and Disconnect") : QStringLiteral("Выйти и отключиться"));
    };
    QObject::connect(&menu, &QMenu::aboutToShow, window, updateTrayLabels);
    updateTrayLabels();
    tray.setContextMenu(&menu);
    bool startupVisibilityDecided = false;
    QObject::connect(showAction, &QAction::triggered, window, [window, &startupVisibilityDecided] {
        startupVisibilityDecided = true;
        window->show();
        window->raise();
        window->requestActivate();
    });
    // Трей появлялся в этом сеансе (CloseHandler): закрытие без трея — выход,
    // только если трея не было с запуска.
    bool traySeen = false;
    QDBusServiceWatcher trayWatcher(QStringLiteral("org.kde.StatusNotifierWatcher"),
        QDBusConnection::sessionBus(), QDBusServiceWatcher::WatchForUnregistration | QDBusServiceWatcher::WatchForOwnerChange);
    QObject::connect(&trayWatcher, &QDBusServiceWatcher::serviceUnregistered, window,
        [showAction](const QString&) { showAction->trigger(); });
    QObject::connect(&trayWatcher, &QDBusServiceWatcher::serviceOwnerChanged, window,
        [showAction, &traySeen](const QString&, const QString& oldOwner, const QString& newOwner) {
            if (!newOwner.isEmpty()) traySeen = true;
            if (!oldOwner.isEmpty() && oldOwner != newOwner) showAction->trigger();
        });
    QObject::connect(&server, &QLocalServer::newConnection, window, [&server, showAction] {
        while (server.hasPendingConnections()) {
            auto* socket = server.nextPendingConnection();
            if (!socket) {
                continue;
            }
            socket->setReadBufferSize(6);
            auto request = std::make_shared<QByteArray>();
            QObject::connect(socket, &QLocalSocket::readyRead, socket, [socket, request, showAction] {
                request->append(socket->read(6 - request->size()));
                if (*request == QByteArrayLiteral("show\n")) {
                    showAction->trigger();
                    socket->write("ok\n", 3);
                    socket->disconnectFromServer();
                } else if (request->size() >= 5) {
                    socket->abort();
                }
            });
            QObject::connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
            QTimer::singleShot(1500, socket, [socket] { socket->abort(); socket->deleteLater(); });
        }
    });
    QObject::connect(&tray, &QSystemTrayIcon::activated, window,
        [showAction](QSystemTrayIcon::ActivationReason reason) {
            if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) {
                showAction->trigger();
            }
        });
    QObject::connect(quitAction, &QAction::triggered, bridge, [bridge] {
        bridge->shutdown();
    });
    QObject::connect(connectAction, &QAction::triggered, bridge, [bridge] {
        bridge->dispatch(QStringLiteral("{\"command\":\"connect\"}"));
    });
    QObject::connect(stopAction, &QAction::triggered, bridge, [bridge] {
        // «Отключить» = Stop, затем Unlock в backend; без сессии то же действие
        // снимает оставшуюся блокировку сети (ADR-018).
        const auto snapshot = QJsonDocument::fromJson(bridge->getSnapshot_json().toUtf8()).object();
        bridge->dispatch(snapshot.value(QStringLiteral("can_stop")).toBool()
                ? QStringLiteral("{\"command\":\"stop\"}")
                : QStringLiteral("{\"command\":\"system_unlock\"}"));
    });
    connectAction->setEnabled(false);
    stopAction->setEnabled(false);
    bool cleanupConfirmed = false;
    bool unlockFailureShown = false;
    const auto advanceSmokeStep = [&, bridge, window] {
        if (!smokeTest || stepIndex >= steps.size() || smokeFailed || stepDispatchPending) return;
        const auto snapshot = QJsonDocument::fromJson(bridge->getSnapshot_json().toUtf8()).object();
        if (snapshot.value(QStringLiteral("closed")).toBool()) return;
        const auto step = steps.at(stepIndex).toObject();
        const auto when = step.value(QStringLiteral("when")).toObject();
        const auto tcp = snapshot.value(QStringLiteral("tcp_result")).toObject();
        for (auto it = when.begin(); it != when.end(); ++it) {
            QJsonValue actual = snapshot.value(it.key());
            if (it.key() == QStringLiteral("tray_available")) actual = QSystemTrayIcon::isSystemTrayAvailable();
            if (it.key() == QStringLiteral("tray_state")) actual = QString::fromLatin1(trayState(snapshot, false).key);
            if (it.key() == QStringLiteral("sources_count")) actual = snapshot.value(QStringLiteral("sources")).toArray().size();
            if (it.key() == QStringLiteral("profiles_count")) actual = snapshot.value(QStringLiteral("profiles")).toArray().size();
            if (it.key() == QStringLiteral("pending")) actual = snapshot.value(QStringLiteral("pending")).isObject();
            if (it.key() == QStringLiteral("tcp_status")) actual = tcp.value(QStringLiteral("status"));
            if (it.key() == QStringLiteral("tcp_samples_count")) actual = tcp.value(QStringLiteral("samples_ms")).toArray().size();
            if (it.key() == QStringLiteral("tcp_samples_requested")) actual = tcp.value(QStringLiteral("samples_requested"));
            if (actual != it.value()) return;
        }
        if (!smoke::matches(qobject_cast<QQuickWindow*>(window), step.value(QStringLiteral("ui_when")).toObject())) return;
        const bool ui = step.value(QStringLiteral("ui")).isObject();
        if (ui == step.value(QStringLiteral("command")).isObject()) {
            smokeFailed = true;
            bridge->shutdown();
            return;
        }
        stepDispatchPending = true;
        ++stepIndex;
        const auto perform = [&, bridge, window, step, ui] {
            if (ui && step.value(QStringLiteral("ui")).toObject().value(QStringLiteral("action")).toString() == QStringLiteral("quit")) {
                quitAction->trigger();
            } else if (ui && step.value(QStringLiteral("ui")).toObject().value(QStringLiteral("action")).toString() == QStringLiteral("menuConnect")) {
                if (!connectAction->isEnabled()) { smokeFailed = true; bridge->shutdown(); }
                else connectAction->trigger();
            } else if (ui && step.value(QStringLiteral("ui")).toObject().value(QStringLiteral("action")).toString() == QStringLiteral("menuDisconnect")) {
                if (!stopAction->isEnabled()) { smokeFailed = true; bridge->shutdown(); }
                else stopAction->trigger();
            } else if (ui) {
                if (!smoke::perform(qobject_cast<QQuickWindow*>(window), step.value(QStringLiteral("ui")).toObject())) {
                    qWarning("yonik smoke: UI action failed at step %lld", static_cast<long long>(stepIndex));
                    smokeFailed = true;
                    bridge->shutdown();
                }
            } else {
                bridge->dispatch(QString::fromUtf8(QJsonDocument(step.value(QStringLiteral("command")).toObject()).toJson(QJsonDocument::Compact)));
            }
            stepDispatchPending = false;
        };
        if ((step.value(QStringLiteral("capture")).toBool() || step.contains(QStringLiteral("capture_name"))) && !screenshot.isEmpty()) {
            const auto path = smoke::capturePath(screenshot, step);
            if (path.isEmpty()) { smokeFailed = true; bridge->shutdown(); return; }
            captureWindow(window, path, [&, bridge, perform](bool saved) {
                if (!saved) { smokeFailed = true; bridge->shutdown(); return; }
                QTimer::singleShot(500, bridge, perform);
            });
        } else {
            QTimer::singleShot(0, bridge, perform);
        }
    };
    QTimer smokeSteps;
    if (smokeTest && !steps.isEmpty()) {
        smokeSteps.setInterval(25);
        QObject::connect(&smokeSteps, &QTimer::timeout, &smokeSteps, advanceSmokeStep);
        smokeSteps.start();
    }
    QObject::connect(bridge, &DesktopBridge::snapshot_jsonChanged, &smokeSteps,
        [&, bridge, window, smokeTest, screenshot] {
            const auto snapshot = QJsonDocument::fromJson(bridge->getSnapshot_json().toUtf8()).object();
            connectAction->setEnabled(snapshot.value(QStringLiteral("can_connect")).toBool());
            const bool networkLocked = !snapshot.value(QStringLiteral("network_lock")).toString().isEmpty();
            const bool systemBusy = snapshot.value(QStringLiteral("system_busy")).toBool();
            // Stop явного отключения уже идёт: трей, как и главная кнопка,
            // показывает «Отключение…» без повторного «Отключить» (user-flow-11).
            const bool disconnecting = systemBusy
                && snapshot.value(QStringLiteral("status")).toString() == QStringLiteral("Stopping");
            stopAction->setEnabled(!disconnecting
                && (snapshot.value(QStringLiteral("can_stop")).toBool() || (networkLocked && !systemBusy)));
            updateTrayLabels();
            // После неудачного выхода диагностика должна быть доступна даже из трея.
            if (snapshot.value(QStringLiteral("error")).toString() == QStringLiteral("cleanup_failed")
                && !snapshot.value(QStringLiteral("closed")).toBool()) {
                showAction->trigger();
            }
            // Явное отключение или выход не скрывают оставшуюся блокировку:
            // окно с карточкой «Сеть заблокирована» показывается один раз на сбой.
            const bool unlockFailed = snapshot.value(QStringLiteral("network_lock")).toString()
                == QStringLiteral("network_unlock_failed");
            if (unlockFailed && !unlockFailureShown && !snapshot.value(QStringLiteral("closed")).toBool()) {
                showAction->trigger();
            }
            unlockFailureShown = unlockFailed;
            const auto startupState = snapshot.value(QStringLiteral("startup")).toObject();
            if (startupState.value(QStringLiteral("attempt")).toString() == QStringLiteral("blocked")
                || !startupState.value(QStringLiteral("error")).toString().isEmpty()
                || snapshot.value(QStringLiteral("preferences_warning")).toBool()
                || (startupState.value(QStringLiteral("attempt")).toString() == QStringLiteral("attempted")
                    && !snapshot.value(QStringLiteral("connection_error")).toString().isEmpty())) {
                showAction->trigger();
            }
            QJsonObject metadata;
            for (const auto* key : {"status", "ready", "busy", "error", "revision", "selected_profile", "closed", "tcp_busy", "can_stop", "network_lock", "system_busy", "connectivity", "display_status", "quit_failed"}) {
                metadata.insert(QLatin1String(key), snapshot.value(QLatin1String(key)));
            }
            const auto sources = snapshot.value(QStringLiteral("sources")).toArray().size();
            const auto profiles = snapshot.value(QStringLiteral("profiles")).toArray().size();
            const bool pending = snapshot.value(QStringLiteral("pending")).isObject();
            metadata.insert(QStringLiteral("source_count"), sources);
            metadata.insert(QStringLiteral("profile_count"), profiles);
            metadata.insert(QStringLiteral("pending"), pending);
            metadata.insert(QStringLiteral("step"), stepIndex);
            metadata.insert(QStringLiteral("window_visible"), window->isVisible());
            metadata.insert(QStringLiteral("tray_available"), QSystemTrayIcon::isSystemTrayAvailable());
            metadata.insert(QStringLiteral("tray_state"), QString::fromLatin1(trayState(snapshot, false).key));
            const auto tcpResult = snapshot.value(QStringLiteral("tcp_result")).toObject();
            const auto tcpStatus = tcpResult.value(QStringLiteral("status"));
            const auto tcpSamples = tcpResult.value(QStringLiteral("samples_ms")).toArray().size();
            const auto tcpRequested = tcpResult.value(QStringLiteral("samples_requested"));
            metadata.insert(QStringLiteral("tcp_status"), tcpStatus);
            metadata.insert(QStringLiteral("tcp_samples_count"), tcpSamples);
            metadata.insert(QStringLiteral("tcp_samples_requested"), tcpRequested);
            metadata.insert(QStringLiteral("probe_present"), snapshot.value(QStringLiteral("probe_result")).isObject());
            if (smokeTest && traceFile.isOpen()) {
                const auto line = QJsonDocument(metadata).toJson(QJsonDocument::Compact) + '\n';
                if (traceFile.pos() + line.size() > 500000 || traceFile.write(line) != line.size()) {
                    smokeFailed = true;
                    bridge->shutdown();
                }
                traceFile.flush();
            }
            advanceSmokeStep();
            if (smokeTest && !screenshot.isEmpty() && !window->property("smokeCaptured").toBool()
                && script.isEmpty() && snapshot.contains(QStringLiteral("sources"))) {
                window->setProperty("smokeCaptured", true);
                QTimer::singleShot(250, window, [&, window, screenshot] {
                    captureWindow(window, screenshot, [&](bool saved) {
                        if (!saved) {
                            smokeFailed = true;
                            bridge->shutdown();
                        }
                    });
                });
            }
            if (snapshot.value(QStringLiteral("closed")).toBool()) {
                cleanupConfirmed = true;
                smokeFailed = smokeFailed || (smokeTest && (stepIndex < steps.size() || stepDispatchPending));
                application.quit();
            }
        });
    if (smokeTest) {
        // Видимость меняется без backend snapshot: trace фиксирует реальный close/relaunch.
        QObject::connect(window, &QWindow::visibleChanged, bridge, [bridge](bool) {
            Q_EMIT bridge->snapshot_jsonChanged();
        });
    }
    CloseHandler closeHandler(*window, *bridge, cleanupConfirmed, traySeen);
    window->installEventFilter(&closeHandler);
    application.installEventFilter(&closeHandler);
    // Qt автоматически регистрирует иконку при последующем появлении tray-сервиса.
    tray.show();
    traySeen = traySeen || QSystemTrayIcon::isSystemTrayAvailable();
    // Hint не скрывает окно до подтверждённой регистрации собственной SNI-иконки.
    // После первого решения поздние tray/network события не скрывают окно снова.
    QTimer startupTrayTimer;
    startupTrayTimer.setInterval(100);
    int startupTrayAttempts = 0;
    bool startupTrayQueryPending = false;
    QObject::connect(&startupTrayTimer, &QTimer::timeout, window, [&] {
        if (startupVisibilityDecided) { startupTrayTimer.stop(); return; }
        const auto snapshot = QJsonDocument::fromJson(bridge->getSnapshot_json().toUtf8()).object();
        const auto startup = snapshot.value(QStringLiteral("startup")).toObject();
        if (!startup.value(QStringLiteral("start_hidden")).toBool()) {
            if (snapshot.contains(QStringLiteral("ready"))) { startupVisibilityDecided = true; startupTrayTimer.stop(); }
            return;
        }
        if (!snapshot.value(QStringLiteral("ready")).toBool()) return;
        if (startupTrayQueryPending) return;
        if (++startupTrayAttempts > 10 || !QSystemTrayIcon::isSystemTrayAvailable()) {
            startupVisibilityDecided = true; startupTrayTimer.stop(); return;
        }
        auto request = QDBusMessage::createMethodCall(QStringLiteral("org.kde.StatusNotifierWatcher"),
            QStringLiteral("/StatusNotifierWatcher"), QStringLiteral("org.freedesktop.DBus.Properties"), QStringLiteral("Get"));
        request << QStringLiteral("org.kde.StatusNotifierWatcher") << QStringLiteral("RegisteredStatusNotifierItems");
        startupTrayQueryPending = true;
        auto* pending = new QDBusPendingCallWatcher(QDBusConnection::sessionBus().asyncCall(request, 500), window);
        QObject::connect(pending, &QDBusPendingCallWatcher::finished, window, [&, pending] {
            QDBusPendingReply<QDBusVariant> reply = *pending;
            pending->deleteLater();
            if (startupVisibilityDecided || reply.isError()) { startupTrayQueryPending = false; return; }
            const auto items = qdbus_cast<QStringList>(reply.value().variant());
            if (items.size() > 64) { startupTrayQueryPending = false; return; }
            QStringList services;
            for (const auto& item : items) {
                if (item.size() > 256 || !item.endsWith(QStringLiteral("/StatusNotifierItem"))) continue;
                const auto service = item.section(QLatin1Char('/'), 0, 0);
                if (service.startsWith(QLatin1Char(':')) || service.startsWith(QStringLiteral("org.kde.StatusNotifierItem-"))) services.append(service);
            }
            if (services.isEmpty()) { startupTrayQueryPending = false; return; }
            // Qt может владеть SNI через отдельную connection с другим unique name.
            // PID реального владельца зарегистрированного item связывает её с GUI.
            const auto remaining = std::make_shared<int>(services.size());
            for (const auto& service : services) {
                auto owner = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.DBus"),
                    QStringLiteral("/org/freedesktop/DBus"), QStringLiteral("org.freedesktop.DBus"), QStringLiteral("GetConnectionUnixProcessID"));
                owner << service;
                auto* ownerPending = new QDBusPendingCallWatcher(QDBusConnection::sessionBus().asyncCall(owner, 500), window);
                QObject::connect(ownerPending, &QDBusPendingCallWatcher::finished, window, [&, ownerPending, remaining] {
                    QDBusPendingReply<uint> pid = *ownerPending;
                    ownerPending->deleteLater();
                    if (--*remaining == 0) startupTrayQueryPending = false;
                    if (startupVisibilityDecided || pid.isError()) return;
                    if (pid.value() == uint(application.applicationPid()) && tray.isVisible() && QSystemTrayIcon::isSystemTrayAvailable()) {
                        startupVisibilityDecided = true;
                        startupTrayTimer.stop();
                        window->hide();
                    }
                });
            }
        });
    });
    startupTrayTimer.start();
    if (smokeTest) {
        // Окно включает 30-секундный deadline системного RPC и подтверждение Stop.
        QTimer::singleShot(45000, bridge, [&, bridge] {
            smokeFailed = smokeFailed || stepIndex < steps.size() || stepDispatchPending;
            if (smokeFailed) qWarning("yonik smoke: incomplete script at step %lld", static_cast<long long>(stepIndex));
            bridge->shutdown();
        });
    }
#if YONIK_P01_TEST_SUPPORT
    // Observer не включает smoke fixture и не меняет normal credentials.
    std::unique_ptr<P01Observer> p01;
    if (qEnvironmentVariableIsSet("YONIK_P01_CONTROL_FD")) {
        if (smokeTest) return 1;
        bool valid = false;
        const int fd = qEnvironmentVariableIntValue("YONIK_P01_CONTROL_FD", &valid);
        if (!valid || fd < 3) return 1;
        p01 = std::make_unique<P01Observer>(fd, window, bridge, showAction, quitAction);
        if (!p01->valid()) return 1;
    }
#endif
    const auto result = application.exec();
    return smokeTest && smokeFailed ? 2 : result;
}
}
