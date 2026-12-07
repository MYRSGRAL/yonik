//! Проверка связности через активный системный туннель (ADR-021).
//!
//! Обычные сокеты процесса без метки helper идут в TUN, поэтому запрос
//! проверки уходит через туннель, а при его отказе блокируется kill switch:
//! мимо VPN он не проходит. Клиент не берёт proxy из окружения, не следует
//! редиректам и не сохраняет соединения между попытками.

use std::time::Duration;

use futures_util::future::select_ok;
use reqwest::{Client, StatusCode, Url, redirect::Policy};

/// Встроенные цели без настроек: `generate_204` двух независимых провайдеров.
/// Ответ 204 без тела отличает настоящий выход в интернет от captive portal
/// и заглушек провайдера (те отвечают 200 или редиректом).
pub const CONNECTIVITY_TARGETS: [&str; 2] = [
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
];
/// Ожидание одного запроса, включая DNS, TCP и TLS через туннель.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
/// Попыток на одну проверку: первая сразу после запуска туннеля может застать
/// ещё не установленное соединение ядра с сервером.
const ATTEMPTS: usize = 3;
/// Пауза между попытками.
const RETRY_PAUSE: Duration = Duration::from_secs(1);

/// Параметры одной проверки.
#[derive(Clone, Debug)]
struct Plan {
    targets: Vec<Url>,
    attempts: usize,
    timeout: Duration,
    pause: Duration,
}

/// Проверяет доступ в интернет встроенными целями: успех, если хотя бы одна
/// из них ответила 204 в одной из попыток. Отмена — drop future.
pub async fn check_internet() -> bool {
    let targets = CONNECTIVITY_TARGETS
        .iter()
        .filter_map(|target| Url::parse(target).ok())
        .collect();
    check(&Plan {
        targets,
        attempts: ATTEMPTS,
        timeout: ATTEMPT_TIMEOUT,
        pause: RETRY_PAUSE,
    })
    .await
}

async fn check(plan: &Plan) -> bool {
    if plan.targets.is_empty() {
        return false;
    }
    let Ok(client) = Client::builder()
        // Переменные HTTP(S)_PROXY не должны уводить проверку мимо туннеля.
        .no_proxy()
        .redirect(Policy::none())
        .referer(false)
        .timeout(plan.timeout)
        .pool_max_idle_per_host(0)
        .build()
    else {
        return false;
    };
    for attempt in 0..plan.attempts {
        if attempt > 0 {
            tokio::time::sleep(plan.pause).await;
        }
        // Цели опрашиваются параллельно: проверка не ждёт медленную, если
        // другая уже ответила.
        let requests = plan.targets.iter().map(|target| {
            let request = client.get(target.clone()).send();
            Box::pin(async move {
                match request.await {
                    Ok(response) if response.status() == StatusCode::NO_CONTENT => Ok(()),
                    _ => Err(()),
                }
            })
        });
        if select_ok(requests).await.is_ok() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{Plan, check};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Ответы локального сервера по порядку соединений; после списка — последний.
    async fn server(responses: &'static [Option<&'static str>]) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("адрес");
        let count = Arc::new(AtomicUsize::new(0));
        let accepted = count.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let index = accepted.fetch_add(1, Ordering::SeqCst);
                let response = responses[index.min(responses.len() - 1)];
                tokio::spawn(async move {
                    let mut request = [0_u8; 1024];
                    let _ = socket.read(&mut request).await;
                    match response {
                        Some(status) => {
                            let reply = format!(
                                "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = socket.write_all(reply.as_bytes()).await;
                        }
                        // Без ответа: проверка должна завершиться по таймауту.
                        None => tokio::time::sleep(Duration::from_secs(30)).await,
                    }
                });
            }
        });
        (format!("http://{address}/generate_204"), count)
    }

    fn plan(targets: &[&str], attempts: usize) -> Plan {
        Plan {
            targets: targets
                .iter()
                .map(|target| target.parse().expect("URL"))
                .collect(),
            attempts,
            timeout: Duration::from_millis(300),
            pause: Duration::from_millis(10),
        }
    }

    #[tokio::test]
    async fn ответ_204_подтверждает_доступ() {
        let (target, count) = server(&[Some("204 No Content")]).await;
        assert!(check(&plan(&[&target], 3)).await);
        assert_eq!(count.load(Ordering::SeqCst), 1, "без лишних попыток");
    }

    #[tokio::test]
    async fn ответ_200_и_редирект_не_доступ() {
        let (ok, ok_count) = server(&[Some("200 OK")]).await;
        let (redirect, _) = server(&[Some("302 Found\r\nLocation: http://127.0.0.1:9/")]).await;
        assert!(!check(&plan(&[&ok, &redirect], 2)).await);
        assert_eq!(ok_count.load(Ordering::SeqCst), 2, "две попытки");
    }

    #[tokio::test]
    async fn повтор_после_неудачной_попытки() {
        let (target, count) =
            server(&[Some("503 Service Unavailable"), Some("204 No Content")]).await;
        assert!(check(&plan(&[&target], 3)).await);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn достаточно_одной_цели_из_двух() {
        let (silent, _) = server(&[None]).await;
        let (target, _) = server(&[Some("204 No Content")]).await;
        let started = Instant::now();
        assert!(check(&plan(&[&silent, &target], 1)).await);
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "не ждёт молчащую цель"
        );
    }

    #[tokio::test]
    async fn молчащая_цель_завершается_по_таймауту() {
        let (silent, count) = server(&[None]).await;
        let started = Instant::now();
        assert!(!check(&plan(&[&silent], 2)).await);
        assert_eq!(count.load(Ordering::SeqCst), 2);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn недоступный_порт_не_доступ() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("порт");
        let address = listener.local_addr().expect("адрес");
        drop(listener);
        assert!(!check(&plan(&[&format!("http://{address}/")], 1)).await);
    }

    #[test]
    fn встроенные_цели_https_независимых_провайдеров() {
        let hosts: Vec<_> = super::CONNECTIVITY_TARGETS
            .iter()
            .map(|target| target.parse::<reqwest::Url>().expect("URL"))
            .inspect(|url| assert_eq!(url.scheme(), "https"))
            .map(|url| url.host_str().expect("host").to_owned())
            .collect();
        assert_eq!(hosts.len(), 2);
        assert_ne!(hosts[0], hosts[1]);
    }
}
