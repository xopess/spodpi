use crate::{
    engines::{EngineConfig, RunningEngine, Scope, validate_custom_dpi_args},
    process,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use spodpi_core::{
    config::{DpiMethod, ProbeTarget, Profile, ProfileError, Strategy, TrafficMode},
    domain::Domain,
    profiles::Catalog,
};
use std::{net::IpAddr, path::Path, process::Stdio, time::Duration};
use tokio::{
    sync::watch,
    time::{Instant, timeout},
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Score {
    pub successes: usize,
    pub total_millis: u64,
}

impl Score {
    fn beats(self, baseline: Self) -> bool {
        self.successes > baseline.successes
            || (self.successes > 0
                && self.successes == baseline.successes
                && baseline.total_millis.saturating_sub(self.total_millis) >= 150)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Progress {
    pub tested: usize,
    pub count: usize,
    pub recommendation: Option<Strategy>,
    pub recommended_method: Option<DpiMethod>,
    pub error: Option<String>,
    pub done: bool,
    pub measurements: Vec<String>,
}

pub fn parse_probe_target(raw: &str) -> Result<ProbeTarget> {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        Ok(ProbeTarget::Ip(ip))
    } else {
        Ok(ProbeTarget::Domain(
            trimmed.parse::<Domain>().context("Geçersiz test hedefi")?,
        ))
    }
}

/// HTTP yanıt kodunu ulaşılabilirlik açısından değerlendirir (5xx sunucu hataları başarı sayılmaz — O23).
pub fn is_http_reachable_status(code: u16) -> bool {
    code < 400 || matches!(code, 401 | 403 | 404 | 405 | 429)
}

pub async fn run(
    profile: Profile,
    catalog: Catalog,
    progress: watch::Sender<Progress>,
    cancel: watch::Receiver<bool>,
    account: (u32, u32),
) {
    let result = measure(profile, &catalog, &progress, cancel, account).await;
    progress.send_modify(|state| {
        state.done = true;
        match result {
            Ok(method) => {
                state.recommended_method = method;
                state.recommendation = method.map(DpiMethod::fallback_strategy);
            }
            Err(error) => state.error = Some(error.to_string()),
        }
    });
}

async fn measure(
    profile: Profile,
    catalog: &Catalog,
    progress: &watch::Sender<Progress>,
    mut cancel: watch::Receiver<bool>,
    account: (u32, u32),
) -> Result<Option<DpiMethod>> {
    validate_custom_dpi_args(&profile.custom_dpi_args)?;
    let selected_ips: Vec<String> = profile
        .selected_ip_targets()?
        .into_iter()
        .map(|t| t.to_nft_element())
        .collect();
    let domains = match profile.selected_domains(catalog) {
        Err(ProfileError::Empty) if profile.traffic_mode == TrafficMode::System => catalog
            .services
            .values()
            .flat_map(|service| service.domains.iter().cloned())
            .collect(),
        Err(ProfileError::Empty) if !selected_ips.is_empty() => Default::default(),
        result => result?,
    };
    let mut probe_targets = profile.probe_targets(catalog);
    if probe_targets.is_empty() && profile.traffic_mode == TrafficMode::System {
        for service in catalog.services.values() {
            for probe in service.probes.iter().take(2) {
                probe_targets.push(ProbeTarget::Domain(probe.clone()));
            }
        }
    }
    let probe_args: Vec<String> = probe_targets
        .into_iter()
        .take(6)
        .map(|t| t.display_host())
        .collect();
    ensure!(
        !probe_args.is_empty(),
        "Strateji testi için geçerli hedef bulunamadı"
    );

    let isp = catalog
        .isps
        .get(&profile.isp)
        .context("Seçili internet servis sağlayıcısı bulunamadı")?;
    let methods = isp.available_methods();
    progress.send_modify(|state| state.count = methods.len());
    let baseline = tokio::select! {
        result = probe(&probe_args, None, account) => result?,
        _ = cancel.wait_for(|value| *value) => return Ok(None),
    };
    let mut best = baseline;
    log_measurement(progress, "Doğrudan", baseline, probe_args.len());
    let mut winner = None;
    let mut first_failure = None;
    let mut tested_successfully = false;
    for (index, &method) in methods.iter().enumerate() {
        if *cancel.borrow() {
            return Ok(None);
        }
        let config = EngineConfig {
            domains: &domains,
            ipset: &selected_ips,
            strategy: method.fallback_strategy(),
            dpi_method: Some(method),
            custom_dpi_args: &profile.custom_dpi_args,
            quic_mode: profile.quic_mode,
            scope: Scope::Probe,
            account,
            unfiltered: profile.traffic_mode == TrafficMode::System,
        };
        let candidate = if profile.traffic_mode == TrafficMode::Legacy {
            RunningEngine::start(profile.engine, config).await
        } else {
            RunningEngine::start_native_zapret(config).await
        };
        match candidate {
            Ok(mut candidate) => {
                let score = tokio::select! {
                    result = candidate.test(&probe_args, account) => Some(result),
                    _ = cancel.wait_for(|value| *value) => None,
                };
                candidate.stop().await?;
                let Some(score) = score else { return Ok(None) };
                match score {
                    Ok(score) => {
                        log_measurement(progress, method.label(), score, probe_args.len());
                        tested_successfully = true;
                        if score.beats(best) {
                            best = score;
                            winner = Some(method);
                        }
                    }
                    Err(error) => {
                        progress.send_modify(|state| {
                            state
                                .measurements
                                .push(format!("{} · ölçüm başarısız · {error}", method.label()))
                        });
                        first_failure.get_or_insert(error);
                    }
                }
            }
            Err(error) => {
                progress.send_modify(|state| {
                    state.measurements.push(format!(
                        "{} · motor başlatılamadı · {error}",
                        method.label()
                    ))
                });
                first_failure.get_or_insert(error);
            }
        }
        progress.send_modify(|state| state.tested = index + 1);
    }
    if !tested_successfully && let Some(error) = first_failure {
        return Err(error);
    }
    Ok(winner)
}

fn log_measurement(
    progress: &watch::Sender<Progress>,
    label: &str,
    score: Score,
    attempted: usize,
) {
    progress.send_modify(|state| {
        state.measurements.push(format!(
            "{label} · başarılı HTTPS {}/{} · başarılı istek toplamı {} ms",
            score.successes, attempted, score.total_millis,
        ))
    });
}

pub async fn probe(targets: &[String], port: Option<u16>, account: (u32, u32)) -> Result<Score> {
    let path = std::env::current_exe()?;
    let path = Path::new(&path);
    process::ensure_root_file(path)?;
    let mut command = process::command(path);
    process::unprivileged(&mut command, account.0, account.1);
    command
        .arg("--probe")
        .arg(port.unwrap_or_default().to_string());
    command.args(targets);
    let output = timeout(
        Duration::from_secs(10),
        command
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .output(),
    )
    .await
    .context("HTTPS test zaman aşımı")??;
    ensure!(output.status.success(), "HTTPS test süreci başarısız");
    Ok(serde_json::from_slice(&output.stdout)?)
}

pub async fn worker(port: u16, targets: Vec<ProbeTarget>) -> Result<()> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_millis(2800))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .http1_only();
    if port != 0 {
        builder = builder.proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))?);
    }
    let client = builder.build()?;
    let mut tasks = tokio::task::JoinSet::new();
    for target in targets {
        let client = client.clone();
        tasks.spawn(async move {
            let start = Instant::now();
            let response = client.get(target.https_url()).send().await.ok()?;
            let code = response.status().as_u16();
            is_http_reachable_status(code).then_some(start.elapsed().as_millis() as u64)
        });
    }
    let mut score = Score::default();
    while let Some(result) = tasks.join_next().await {
        if let Some(millis) = result? {
            score.successes += 1;
            score.total_millis += millis;
        }
    }
    println!("{}", serde_json::to_string(&score)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Score, is_http_reachable_status, parse_probe_target};
    use spodpi_core::config::ProbeTarget;

    #[test]
    fn ranking_prefers_reachability_and_requires_observable_latency_improvement() {
        let baseline = Score {
            successes: 1,
            total_millis: 200,
        };
        assert!(
            Score {
                successes: 2,
                total_millis: 200
            }
            .beats(baseline)
        );
        assert!(
            !Score {
                successes: 1,
                total_millis: 80
            }
            .beats(baseline)
        );
        assert!(
            Score {
                successes: 1,
                total_millis: 40
            }
            .beats(baseline)
        );
        assert!(!Score::default().beats(Score::default()));
    }

    #[test]
    fn probe_targets_parse_domains_and_ips_and_reject_5xx_as_unreachable() {
        assert!(matches!(
            parse_probe_target("discord.com").unwrap(),
            ProbeTarget::Domain(_)
        ));
        assert!(matches!(
            parse_probe_target("1.1.1.1").unwrap(),
            ProbeTarget::Ip(_)
        ));
        assert!(matches!(
            parse_probe_target("2001:db8::1").unwrap(),
            ProbeTarget::Ip(_)
        ));
        assert!(parse_probe_target("not valid!").is_err());

        assert!(is_http_reachable_status(200));
        assert!(is_http_reachable_status(405));
        assert!(!is_http_reachable_status(500));
        assert!(!is_http_reachable_status(503));
    }
}
