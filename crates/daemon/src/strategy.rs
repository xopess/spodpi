use crate::{
    engines::{EngineConfig, RunningEngine, Scope},
    process,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use spodpi_core::{
    config::{DpiMethod, Profile, ProfileError, Strategy, TrafficMode},
    domain::Domain,
    profiles::Catalog,
};
use std::{collections::BTreeSet, path::Path, process::Stdio, time::Duration};
use tokio::{
    sync::watch,
    time::{Instant, timeout},
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Score {
    successes: usize,
    total_millis: u64,
}

impl Score {
    fn beats(self, baseline: Self) -> bool {
        self.successes > baseline.successes
            || (self.successes > 0
                && self.successes == baseline.successes
                && self.total_millis.saturating_add(50) < baseline.total_millis)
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
    let domains = match profile.selected_domains(catalog) {
        Err(ProfileError::Empty) if profile.traffic_mode == TrafficMode::System => catalog
            .services
            .values()
            .flat_map(|service| service.domains.iter().cloned())
            .collect(),
        result => result?,
    };
    let mut probe_domains: BTreeSet<Domain> = profile.domains.clone();
    for id in &profile.services {
        if let Some(service) = catalog.services.get(id) {
            probe_domains.extend(service.probes.iter().cloned());
        }
    }
    if probe_domains.is_empty() && profile.traffic_mode == TrafficMode::System {
        for service in catalog.services.values() {
            probe_domains.extend(service.probes.iter().cloned());
        }
    }
    if probe_domains.is_empty() {
        probe_domains.extend(domains.iter().cloned());
    }
    let probe_domains: Vec<_> = probe_domains.into_iter().take(6).collect();
    let isp = catalog
        .isps
        .get(&profile.isp)
        .context("Seçili internet servis sağlayıcısı bulunamadı")?;
    let methods = isp.available_methods();
    progress.send_modify(|state| state.count = methods.len());
    let baseline = tokio::select! {
        result = probe(&probe_domains, None, account) => result?,
        _ = cancel.wait_for(|value| *value) => return Ok(None),
    };
    let mut best = baseline;
    log_measurement(progress, "Doğrudan", baseline, probe_domains.len());
    let mut winner = None;
    let mut first_failure = None;
    let mut tested_successfully = false;
    for (index, &method) in methods.iter().enumerate() {
        if *cancel.borrow() {
            return Ok(None);
        }
        let config = EngineConfig {
            domains: &domains,
            strategy: method.fallback_strategy(),
            dpi_method: Some(method),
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
                    result = candidate.test(&probe_domains, account) => Some(result),
                    _ = cancel.wait_for(|value| *value) => None,
                };
                candidate.stop().await?;
                let Some(score) = score else { return Ok(None) };
                match score {
                    Ok(score) => {
                        log_measurement(progress, method.label(), score, probe_domains.len());
                        tested_successfully = true;
                        if score.beats(best) {
                            best = score;
                            winner = Some(method);
                        }
                    }
                    Err(error) => {
                        progress.send_modify(|state| {
                            state.measurements.push(format!(
                                "{} · ölçüm başarısız · {error}",
                                method.label()
                            ))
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

pub async fn probe(domains: &[Domain], port: Option<u16>, account: (u32, u32)) -> Result<Score> {
    let path = std::env::current_exe()?;
    let path = Path::new(&path);
    process::ensure_root_file(path)?;
    let mut command = process::command(path);
    process::unprivileged(&mut command, account.0, account.1);
    command
        .arg("--probe")
        .arg(port.unwrap_or_default().to_string());
    command.args(domains.iter().map(Domain::as_str));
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

pub async fn worker(port: u16, domains: Vec<Domain>) -> Result<()> {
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
    for domain in domains {
        let client = client.clone();
        tasks.spawn(async move {
            let start = Instant::now();
            let response = client.get(format!("https://{domain}/")).send().await.ok()?;
            let code = response.status().as_u16();
            (code < 400 || matches!(code, 401 | 403 | 404 | 405 | 429))
                .then_some(start.elapsed().as_millis() as u64)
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
    use super::Score;

    #[test]
    fn ranking_prefers_reachability_and_requires_observable_latency_improvement() {
        let baseline = Score {
            successes: 1,
            total_millis: 100,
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
}
