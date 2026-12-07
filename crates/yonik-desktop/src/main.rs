#![deny(unsafe_code)]

mod dispatch_error;

// Модуль содержит только декларацию сгенерированного FFI.
#[allow(unsafe_code)]
mod bridge;

#[forbid(unsafe_code)]
mod bridge_impl;

use std::{os::unix::fs::DirBuilderExt, path::PathBuf};
use yonik_desktop::HostConfig;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut data_dir = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
        .ok_or("Не задан домашний каталог данных")?
        // Старый каталог сохраняет доступ к зашифрованной БД после ребрендинга.
        .join("tofu");
    let mut explicit_data_dir = false;
    let mut smoke_test = false;
    let mut start_hidden = false;
    let mut screenshot = None;
    let mut script = None;
    let mut trace = None;
    let mut smoke_connectivity = None;
    let mut arguments = std::env::args_os().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--data-dir") => {
                data_dir = PathBuf::from(arguments.next().ok_or("Не задан --data-dir")?);
                explicit_data_dir = true;
            }
            Some("--smoke-test") => smoke_test = true,
            Some("--start-hidden") => start_hidden = true,
            Some("--smoke-script") => {
                script = Some(PathBuf::from(
                    arguments.next().ok_or("Не задан --smoke-script")?,
                ));
            }
            Some("--smoke-trace") => {
                trace = Some(PathBuf::from(
                    arguments.next().ok_or("Не задан --smoke-trace")?,
                ));
            }
            // Итог проверки связности в smoke-test: внешней сети смоки не трогают.
            Some("--smoke-connectivity") => {
                smoke_connectivity = Some(
                    match arguments
                        .next()
                        .as_deref()
                        .and_then(std::ffi::OsStr::to_str)
                    {
                        Some("online") => true,
                        Some("offline") => false,
                        _ => return Err("--smoke-connectivity: online или offline".into()),
                    },
                );
            }
            Some("--smoke-screenshot") => {
                screenshot = Some(PathBuf::from(
                    arguments.next().ok_or("Не задан --smoke-screenshot")?,
                ));
            }
            // Legacy: пункты меню прежних версий передают каталог ядер снятого
            // локального прокси. Ядро выбирает helper из системного реестра,
            // поэтому значение принимается для совместимости и не используется.
            Some("--engine-dir") => {
                arguments.next().ok_or("Не задан --engine-dir")?;
            }
            _ => return Err("Неизвестный параметр командной строки".into()),
        }
    }
    if (smoke_test && !explicit_data_dir)
        || ((screenshot.is_some()
            || script.is_some()
            || trace.is_some()
            || smoke_connectivity.is_some())
            && !smoke_test)
    {
        return Err(
            "--smoke-test требует явный --data-dir; screenshot доступен только в smoke-test".into(),
        );
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&data_dir)?;
    let data_dir = std::fs::canonicalize(data_dir)?;
    let mut config =
        HostConfig::new(data_dir.clone(), data_dir.join("engines")).with_start_hidden(start_hidden);
    if smoke_test {
        let mut key = zeroize::Zeroizing::new([0_u8; 32]);
        getrandom::getrandom(key.as_mut()).map_err(|_| "Не удалось создать тестовый ключ")?;
        config = config.with_ephemeral_key(*key);
        // Smoke-test без внешней сети: проверка связности (ADR-021) не делает
        // запросов и по умолчанию подтверждает доступ.
        let online = smoke_connectivity.unwrap_or(true);
        config = config.with_connectivity_probe(move || std::future::ready(online));
    } else {
        config = config.with_internet_check();
    }
    bridge_impl::configure(config).map_err(|_| "Конфигурация уже задана")?;
    let data_dir = data_dir.to_str().ok_or("Путь данных должен быть UTF-8")?;
    let screenshot = screenshot
        .as_deref()
        .map(|path| path.to_str().ok_or("Путь screenshot должен быть UTF-8"))
        .transpose()?
        .unwrap_or("");
    let script = script
        .as_deref()
        .map(|path| path.to_str().ok_or("Путь script должен быть UTF-8"))
        .transpose()?
        .unwrap_or("");
    let trace = trace
        .as_deref()
        .map(|path| path.to_str().ok_or("Путь trace должен быть UTF-8"))
        .transpose()?
        .unwrap_or("");
    let code = bridge::ffi::run_application(
        &data_dir.into(),
        smoke_test,
        &screenshot.into(),
        &script.into(),
        &trace.into(),
    );
    if code == 0 {
        Ok(())
    } else {
        Err(format!("Qt завершился с кодом {code}").into())
    }
}
