//! Bounded, read-only audio collector for ALSA cards, `PipeWire`, `PulseAudio`, and user services.

use crate::probe::{
    DEFAULT_MAX_PROBE_OUTPUT_BYTES, NoopProbeRunner, ProbeOutput, ProbeRequest, ProbeRunner,
    ProbeStatus, SystemProbeRunner, emit_probe_evidence, resolve_allowlisted_binary,
};
use crate::system_collectors::run_bounded;
use crate::{
    Collector, CollectorContext, make_evidence_with_source, now_unix_millis, run_probe_bounded,
};
use async_trait::async_trait;
use ld_config::redact_text;
use ld_domain::{
    AppError, DiagnosticCategory, Evidence, EvidenceSource, ScanId, ScanRequest, UnixMillis,
};
use ld_platform::{DEFAULT_MAX_FILE_BYTES, read_bounded_file_contained};
use serde_json::{Map, Value, json};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const AUDIO_USER_UNITS: &[&str] = &["pipewire", "pipewire-pulse", "wireplumber"];

/// Collects ALSA card inventory from `/proc/asound/cards` and optional read-only audio probes.
///
/// Always emits `audio.audible_output_verified = false` because software state alone cannot prove
/// audible sound output.
#[derive(Clone)]
pub struct AudioCollector {
    root: PathBuf,
    max_file_bytes: usize,
    runner: Arc<dyn ProbeRunner>,
}

impl fmt::Debug for AudioCollector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudioCollector")
            .field("root", &self.root)
            .field("max_file_bytes", &self.max_file_bytes)
            .finish_non_exhaustive()
    }
}

impl AudioCollector {
    /// Creates a collector targeting `/` with [`SystemProbeRunner`].
    pub fn new() -> Self {
        Self::with_probe_runner("/", DEFAULT_MAX_FILE_BYTES, Arc::new(SystemProbeRunner))
    }

    /// Creates a fixture-isolated collector targeting `root` with [`NoopProbeRunner`].
    pub fn with_root(root: impl Into<PathBuf>, max_file_bytes: usize) -> Self {
        Self::with_probe_runner(root, max_file_bytes, Arc::new(NoopProbeRunner))
    }

    /// Creates a collector with an explicit [`ProbeRunner`] for mock or host execution.
    pub fn with_probe_runner(
        root: impl Into<PathBuf>,
        max_file_bytes: usize,
        runner: Arc<dyn ProbeRunner>,
    ) -> Self {
        Self {
            root: root.into(),
            max_file_bytes,
            runner,
        }
    }
}

impl Default for AudioCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Collector for AudioCollector {
    fn id(&self) -> &'static str {
        "system.audio"
    }

    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::Audio
    }

    async fn collect(
        &self,
        _req: &ScanRequest,
        ctx: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        let started = Instant::now();
        let root = self.root.clone();
        let max_bytes = self.max_file_bytes;
        let scan_id = ctx.scan_id;
        let observed_at = now_unix_millis();

        let (alsa_cards, mut records) = {
            let cards_res = run_bounded(ctx.timeout_ms, move || {
                // Preserve ErrorCode::NotFound when proc/asound/cards itself is absent.
                let raw =
                    read_bounded_file_contained(&root, &root.join("proc/asound/cards"), max_bytes)?;
                let cards: Vec<String> = raw
                    .lines()
                    .filter(|line| is_alsa_card_header(line))
                    .map(|line| redact_text(line.trim()).0)
                    .collect();
                let out = vec![
                    make_evidence_with_source(
                        scan_id,
                        "system.audio",
                        "audio.alsa_cards_count",
                        json!(cards.len()),
                        None,
                        observed_at,
                        EvidenceSource::Procfs,
                    ),
                    make_evidence_with_source(
                        scan_id,
                        "system.audio",
                        "audio.alsa_cards",
                        json!(cards),
                        None,
                        observed_at,
                        EvidenceSource::Procfs,
                    ),
                ];
                Ok(out)
            })
            .await?;

            let cards = cards_res
                .iter()
                .find(|ev| ev.key == "audio.alsa_cards")
                .and_then(|ev| ev.value.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            (cards, cards_res)
        };

        let alsa_bt_count = alsa_cards
            .iter()
            .filter(|card| is_bluetooth_label(card))
            .count();
        let pactl_state = self
            .collect_pactl(scan_id, observed_at, started, ctx.timeout_ms, &mut records)
            .await;
        // Avoid double-counting Bluetooth devices exposed in both ALSA and pactl.
        let bluetooth_card_count = alsa_bt_count.max(pactl_state.bluetooth_cards);
        let pipewire_available = self
            .collect_pw_cli(
                pactl_state.server_is_pipewire,
                scan_id,
                observed_at,
                started,
                ctx.timeout_ms,
                &mut records,
            )
            .await;
        self.collect_aplay(scan_id, observed_at, started, ctx.timeout_ms, &mut records)
            .await;
        let user_service_states = self
            .collect_user_services(scan_id, observed_at, started, ctx.timeout_ms, &mut records)
            .await;

        push_audio_summary(
            &mut records,
            scan_id,
            self.id(),
            observed_at,
            pipewire_available,
            pactl_state,
            bluetooth_card_count,
            user_service_states,
        );

        Ok(records)
    }
}

#[allow(clippy::too_many_arguments)]
fn push_audio_summary(
    records: &mut Vec<Evidence>,
    scan_id: ScanId,
    collector_id: &str,
    observed_at: UnixMillis,
    pipewire_available: Value,
    pactl_state: PactlState,
    bluetooth_card_count: usize,
    user_service_states: Value,
) {
    records.push(make_cmd(
        scan_id,
        "audio.pipewire_available",
        pipewire_available,
        observed_at,
    ));
    records.push(make_cmd(
        scan_id,
        "audio.pulseaudio_available",
        pactl_state.pulseaudio_available,
        observed_at,
    ));
    records.push(make_cmd(
        scan_id,
        "audio.default_sink",
        pactl_state.default_sink,
        observed_at,
    ));
    records.push(make_cmd(
        scan_id,
        "audio.default_sink_muted",
        pactl_state.default_sink_muted,
        observed_at,
    ));
    records.push(make_cmd(
        scan_id,
        "audio.default_source",
        pactl_state.default_source,
        observed_at,
    ));
    records.push(make_cmd(
        scan_id,
        "audio.default_source_muted",
        pactl_state.default_source_muted,
        observed_at,
    ));
    records.push(make_evidence_with_source(
        scan_id,
        collector_id,
        "audio.bluetooth_card_count",
        json!(bluetooth_card_count),
        None,
        observed_at,
        EvidenceSource::Procfs,
    ));
    let pipewire_active = pipewire_active_from_user_services(&user_service_states);
    records.push(make_cmd(
        scan_id,
        "audio.user_service_states",
        user_service_states,
        observed_at,
    ));
    if let Some(active) = pipewire_active {
        records.push(make_cmd(
            scan_id,
            "service.user.pipewire.active",
            json!(active),
            observed_at,
        ));
    }
    records.push(make_evidence_with_source(
        scan_id,
        collector_id,
        "audio.audible_output_verified",
        json!(false),
        None,
        observed_at,
        EvidenceSource::Procfs,
    ));
}

struct PactlState {
    pulseaudio_available: Value,
    server_is_pipewire: bool,
    default_sink: Value,
    default_sink_muted: Value,
    default_source: Value,
    default_source_muted: Value,
    bluetooth_cards: usize,
}

impl Default for PactlState {
    fn default() -> Self {
        Self {
            pulseaudio_available: json!("tool_missing"),
            server_is_pipewire: false,
            default_sink: json!("tool_missing"),
            default_sink_muted: json!("tool_missing"),
            default_source: json!("tool_missing"),
            default_source_muted: json!("tool_missing"),
            bluetooth_cards: 0,
        }
    }
}

impl AudioCollector {
    async fn collect_pw_cli(
        &self,
        server_is_pipewire: bool,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) -> Value {
        let Some(pw_cli) = resolve_allowlisted_binary(&self.root, &["/usr/bin/pw-cli"]) else {
            return if server_is_pipewire {
                json!(true)
            } else {
                json!("tool_missing")
            };
        };
        let pw_out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: pw_cli,
                args: vec!["info".to_owned(), "0".to_owned()],
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: Some(&["--version"]),
            },
            started,
            timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            scan_id,
            self.id(),
            "audio.pw_cli",
            &pw_out,
            observed_at,
        );
        match pw_out.status {
            ProbeStatus::NonZeroExit if !server_is_pipewire => json!(false),
            ProbeStatus::Ok | ProbeStatus::NonZeroExit => json!(true),
            status if !server_is_pipewire => json!(status.as_str()),
            _ => json!(true),
        }
    }

    async fn collect_aplay(
        &self,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) {
        let Some(aplay) = resolve_allowlisted_binary(&self.root, &["/usr/bin/aplay"]) else {
            return;
        };
        let aplay_out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: aplay,
                args: vec!["-l".to_owned()],
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: Some(&["--version"]),
            },
            started,
            timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            scan_id,
            self.id(),
            "audio.aplay",
            &aplay_out,
            observed_at,
        );
    }

    #[allow(clippy::too_many_arguments)]
    async fn collect_pactl_mute(
        &self,
        pactl: &'static str,
        subcommand: &str,
        probe_id: &str,
        target: Option<&str>,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) -> Value {
        let Some(name) = target.filter(|name| is_safe_audio_target(name)) else {
            return json!("not_detected");
        };
        let mute_out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: pactl,
                args: vec![subcommand.to_owned(), name.to_owned()],
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: None,
            },
            started,
            timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            scan_id,
            self.id(),
            probe_id,
            &mute_out,
            observed_at,
        );
        parse_mute_output(&mute_out)
    }

    async fn collect_pactl_bluetooth_cards(
        &self,
        pactl: &'static str,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) -> usize {
        let cards_out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: pactl,
                args: vec!["list".to_owned(), "cards".to_owned(), "short".to_owned()],
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: None,
            },
            started,
            timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            scan_id,
            self.id(),
            "audio.pactl_cards",
            &cards_out,
            observed_at,
        );
        if cards_out.status == ProbeStatus::Ok {
            cards_out
                .stdout
                .lines()
                .filter(|line| is_bluetooth_label(line))
                .count()
        } else {
            0
        }
    }

    async fn collect_pactl(
        &self,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) -> PactlState {
        let Some(pactl) = resolve_allowlisted_binary(&self.root, &["/usr/bin/pactl"]) else {
            return PactlState::default();
        };
        let info_out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: pactl,
                args: vec!["info".to_owned()],
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: Some(&["--version"]),
            },
            started,
            timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            scan_id,
            self.id(),
            "audio.pactl_info",
            &info_out,
            observed_at,
        );

        let mut state = PactlState::default();
        match info_out.status {
            ProbeStatus::Ok => {
                state.pulseaudio_available = json!(true);
                let parsed = parse_pactl_info(&info_out.stdout);
                state.server_is_pipewire = parsed
                    .server_name
                    .as_deref()
                    .is_some_and(|name| name.to_ascii_lowercase().contains("pipewire"));
                state.default_sink = parsed
                    .default_sink
                    .as_deref()
                    .map_or_else(|| json!("not_detected"), |s| json!(redact_text(s).0));
                state.default_source = parsed
                    .default_source
                    .as_deref()
                    .map_or_else(|| json!("not_detected"), |s| json!(redact_text(s).0));
                state.default_sink_muted = self
                    .collect_pactl_mute(
                        pactl,
                        "get-sink-mute",
                        "audio.pactl_sink_mute",
                        parsed.default_sink.as_deref(),
                        scan_id,
                        observed_at,
                        started,
                        timeout_ms,
                        records,
                    )
                    .await;
                state.default_source_muted = self
                    .collect_pactl_mute(
                        pactl,
                        "get-source-mute",
                        "audio.pactl_source_mute",
                        parsed.default_source.as_deref(),
                        scan_id,
                        observed_at,
                        started,
                        timeout_ms,
                        records,
                    )
                    .await;
                state.bluetooth_cards = self
                    .collect_pactl_bluetooth_cards(
                        pactl,
                        scan_id,
                        observed_at,
                        started,
                        timeout_ms,
                        records,
                    )
                    .await;
            }
            ProbeStatus::NonZeroExit => {
                state.pulseaudio_available = json!(false);
                state.default_sink = json!("not_detected");
                state.default_sink_muted = json!("not_detected");
                state.default_source = json!("not_detected");
                state.default_source_muted = json!("not_detected");
            }
            other => {
                let status = json!(other.as_str());
                state.pulseaudio_available = status.clone();
                state.default_sink = status.clone();
                state.default_sink_muted = status.clone();
                state.default_source = status.clone();
                state.default_source_muted = status;
            }
        }
        state
    }

    async fn collect_user_services(
        &self,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) -> Value {
        let Some(systemctl) = resolve_allowlisted_binary(&self.root, &["/usr/bin/systemctl"])
        else {
            return json!("tool_missing");
        };

        let mut args = vec!["--user".to_owned(), "is-active".to_owned()];
        args.extend(AUDIO_USER_UNITS.iter().map(|unit| (*unit).to_owned()));
        let svc_out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: systemctl,
                args,
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: Some(&["--version"]),
            },
            started,
            timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            scan_id,
            self.id(),
            "audio.user_services",
            &svc_out,
            observed_at,
        );

        match svc_out.status {
            ProbeStatus::Ok | ProbeStatus::NonZeroExit => {
                let lines: Vec<&str> = svc_out.stdout.lines().map(str::trim).collect();
                if lines.is_empty() {
                    return json!("unavailable");
                }
                let mut map = Map::new();
                for (idx, unit) in AUDIO_USER_UNITS.iter().enumerate() {
                    let state = lines
                        .get(idx)
                        .filter(|s| !s.is_empty())
                        .map_or_else(|| "unknown".to_owned(), |s| redact_text(s).0);
                    map.insert((*unit).to_owned(), json!(state));
                }
                Value::Object(map)
            }
            other => json!(other.as_str()),
        }
    }
}

struct PactlInfo {
    server_name: Option<String>,
    default_sink: Option<String>,
    default_source: Option<String>,
}

fn parse_pactl_info(stdout: &str) -> PactlInfo {
    let mut server_name = None;
    let mut default_sink = None;
    let mut default_source = None;
    for line in stdout.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let trimmed_val = value.trim();
        if trimmed_val.is_empty() {
            continue;
        }
        match key.trim() {
            "Server Name" => server_name = Some(trimmed_val.to_owned()),
            "Default Sink" => default_sink = Some(trimmed_val.to_owned()),
            "Default Source" => default_source = Some(trimmed_val.to_owned()),
            _ => {}
        }
    }
    PactlInfo {
        server_name,
        default_sink,
        default_source,
    }
}

fn parse_mute_output(output: &ProbeOutput) -> Value {
    match output.status {
        ProbeStatus::Ok => {
            let lower = output.stdout.to_ascii_lowercase();
            if lower.contains("mute: yes") {
                json!(true)
            } else if lower.contains("mute: no") {
                json!(false)
            } else {
                json!("unavailable")
            }
        }
        other => json!(other.as_str()),
    }
}

fn is_alsa_card_header(line: &str) -> bool {
    let trimmed = line.trim_start();
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return false;
    }
    let after_digits = &trimmed[digits..];
    let after_ws = after_digits.trim_start();
    after_ws.len() < after_digits.len() && after_ws.starts_with('[')
}

fn is_bluetooth_label(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("bluetooth") || lower.contains("bluez") || lower.contains("a2dp")
}

fn is_safe_audio_target(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name.len() <= 256
        && name
            .chars()
            .all(|ch| !ch.is_control() && !ch.is_whitespace())
}

fn pipewire_active_from_user_services(user_service_states: &Value) -> Option<bool> {
    match user_service_states.as_object()?.get("pipewire")?.as_str()? {
        "active" => Some(true),
        "inactive" | "failed" | "dead" | "deactivating" => Some(false),
        _ => None,
    }
}

fn make_cmd(scan_id: ScanId, key: &str, value: Value, observed_at: UnixMillis) -> Evidence {
    make_evidence_with_source(
        scan_id,
        "system.audio",
        key,
        value,
        None,
        observed_at,
        EvidenceSource::Command,
    )
}
