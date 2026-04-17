use std::thread;

use crate::card::{DetectedCard, ResolvedCard};
use crate::config::{AccessCodeMode, RuntimeOptions};
use crate::error::{AppError, SpiceError};
use crate::ffi::{AimeDll, describe_hresult};
use crate::reporter::Reporter;
use crate::spice::{SpiceApiClient, SpiceTransport};

pub struct ReaderEngine {
    options: RuntimeOptions,
    last_seen: Option<DetectedCard>,
    last_forwarded_idm_hex: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReaderAction {
    Debug(String),
    Info(String),
    Forward {
        card_label: &'static str,
        idm_hex: String,
    },
    ClearForwarded,
}

impl ReaderEngine {
    pub fn new(options: RuntimeOptions) -> Self {
        Self {
            options,
            last_seen: None,
            last_forwarded_idm_hex: None,
        }
    }

    pub fn run_loop<T: SpiceTransport>(
        &mut self,
        dll: &AimeDll,
        spice: &mut SpiceApiClient<T>,
        reporter: &mut dyn Reporter,
    ) -> Result<(), AppError> {
        reporter.info("Polling cards. Press Ctrl+C to stop.");

        loop {
            self.tick_poll(dll, reporter)?;
            let current = dll.read_current_card(self.options.unit_no)?;
            self.process_detection(current, spice, reporter)?;
            thread::sleep(self.options.interval);
        }
    }

    pub fn process_detection<T: SpiceTransport>(
        &mut self,
        current: Option<DetectedCard>,
        spice: &mut SpiceApiClient<T>,
        reporter: &mut dyn Reporter,
    ) -> Result<(), AppError> {
        let actions = self.plan_actions(current);
        self.apply_actions(actions, spice, reporter)
    }

    fn tick_poll(&self, dll: &AimeDll, reporter: &mut dyn Reporter) -> Result<(), AppError> {
        // `aime_io_nfc_poll` only advances the DLL's internal detection pass. The
        // actual Aime/FeliCa payload is fetched afterwards via `read_current_card`.
        let hr = dll.poll(self.options.unit_no)?;
        reporter.debug(&format!("aime_io_nfc_poll -> {}", describe_hresult(hr)));
        Ok(())
    }

    fn plan_actions(&mut self, current: Option<DetectedCard>) -> Vec<ReaderAction> {
        match current {
            Some(card) => self.plan_present_card(card),
            None => self.plan_no_card(),
        }
    }

    fn plan_present_card(&mut self, detected: DetectedCard) -> Vec<ReaderAction> {
        let resolved = ResolvedCard::from_detected(detected);
        let is_new_card = self.last_seen != Some(detected);
        self.last_seen = Some(detected);

        let mut actions = Vec::new();
        if is_new_card {
            actions.extend(self.describe_resolved_card(&resolved));
        }

        match (&resolved, self.options.access_code_mode) {
            (ResolvedCard::AccessCode { .. }, AccessCodeMode::Reject) => {
                self.last_forwarded_idm_hex = None;
                if is_new_card {
                    actions.push(ReaderAction::Info(
                        self.options
                            .access_code_mode
                            .rejection_message()
                            .to_string(),
                    ));
                }
            }
            (ResolvedCard::AccessCode { .. }, AccessCodeMode::Idm)
            | (ResolvedCard::Felica { .. }, _) => match resolved.forward_idm() {
                Ok(idm) => actions.push(ReaderAction::Forward {
                    card_label: card_label(&resolved),
                    idm_hex: idm.to_hex(),
                }),
                Err(_) => {
                    self.last_forwarded_idm_hex = None;
                    actions.push(ReaderAction::ClearForwarded);
                }
            },
        }

        actions
    }

    fn plan_no_card(&mut self) -> Vec<ReaderAction> {
        let mut actions = Vec::new();
        if self.last_seen.take().is_some() {
            actions.push(ReaderAction::Info("Card removed.".to_string()));
        } else {
            actions.push(ReaderAction::Debug("No card present.".to_string()));
        }
        self.last_forwarded_idm_hex = None;
        actions.push(ReaderAction::ClearForwarded);
        actions
    }

    fn describe_resolved_card(&self, resolved: &ResolvedCard) -> Vec<ReaderAction> {
        let mut actions = Vec::new();

        match resolved {
            ResolvedCard::AccessCode {
                access_code,
                restored_idm,
            } => {
                actions.push(ReaderAction::Info(format!(
                    "Aime Access Code detected: {}",
                    access_code.to_hex()
                )));
                match restored_idm {
                    Ok(idm) => {
                        let idm_hex = idm.to_hex();
                        actions.push(ReaderAction::Info(format!(
                            "FeliCa IDm restored from Access Code: {idm_hex}"
                        )));
                        if let Ok(konami_card) = idm.konami_card_number() {
                            actions.push(ReaderAction::Info(format!(
                                "Konami card number (debug only): {konami_card}"
                            )));
                        }
                    }
                    Err(err) => actions.push(ReaderAction::Info(format!(
                        "Failed to restore Aime Access Code to FeliCa IDm: {err}"
                    ))),
                }
            }
            ResolvedCard::Felica { idm } => {
                let idm_hex = idm.to_hex();
                actions.push(ReaderAction::Info(format!(
                    "FeliCa IDm detected: {idm_hex}"
                )));
                if let Ok(konami_card) = idm.konami_card_number() {
                    actions.push(ReaderAction::Info(format!(
                        "Konami card number (debug only): {konami_card}"
                    )));
                }
            }
        }

        actions
    }

    fn apply_actions<T: SpiceTransport>(
        &mut self,
        actions: Vec<ReaderAction>,
        spice: &mut SpiceApiClient<T>,
        reporter: &mut dyn Reporter,
    ) -> Result<(), AppError> {
        for action in actions {
            match action {
                ReaderAction::Debug(message) => reporter.debug(&message),
                ReaderAction::Info(message) => reporter.info(&message),
                ReaderAction::ClearForwarded => self.last_forwarded_idm_hex = None,
                ReaderAction::Forward {
                    card_label,
                    idm_hex,
                } => self.forward_card(spice, card_label, &idm_hex, reporter)?,
            }
        }

        Ok(())
    }

    fn forward_card<T: SpiceTransport>(
        &mut self,
        spice: &mut SpiceApiClient<T>,
        card_label: &'static str,
        idm_hex: &str,
        reporter: &mut dyn Reporter,
    ) -> Result<(), AppError> {
        match spice.insert_card(self.options.unit_no, idm_hex) {
            Ok(()) => {
                if self.last_forwarded_idm_hex.as_deref() != Some(idm_hex) {
                    reporter.info(&format!(
                        "Forwarded {card_label} as Spice2x card.insert({}, {})",
                        self.options.unit_no, idm_hex
                    ));
                    self.last_forwarded_idm_hex = Some(idm_hex.to_string());
                }
                Ok(())
            }
            Err(err) if self.options.offline => {
                reporter.info(&format!(
                    "Ignoring Spice2x API error while forwarding {card_label} as card.insert({}, {}): {err}",
                    self.options.unit_no, idm_hex
                ));
                Ok(())
            }
            Err(err) => Err(SpiceError::forward_card(card_label, err).into()),
        }
    }
}

fn card_label(card: &ResolvedCard) -> &'static str {
    match card {
        ResolvedCard::AccessCode { .. } => "Aime Access Code",
        ResolvedCard::Felica { .. } => "FeliCa card",
    }
}

#[cfg(test)]
mod tests {
    use super::ReaderEngine;
    use crate::card::{AccessCodeBcd, DetectedCard, FelicaIdm};
    use crate::config::{AccessCodeMode, RuntimeOptions};
    use crate::error::SpiceError;
    use crate::reporter::RecordingReporter;
    use crate::spice::{SpiceApiClient, SpiceTransport};
    use std::collections::VecDeque;
    use std::path::PathBuf;
    use std::time::Duration;

    #[derive(Default)]
    struct FakeTransport {
        responses: VecDeque<Result<Vec<u8>, SpiceError>>,
        requests: Vec<Vec<u8>>,
    }

    impl FakeTransport {
        fn ok_response(id: u64) -> Vec<u8> {
            serde_json::to_vec(&serde_json::json!({ "id": id, "errors": [] })).unwrap()
        }

        fn push_ok(&mut self, id: u64) {
            self.responses.push_back(Ok(Self::ok_response(id)));
        }

        fn push_err(&mut self, err: SpiceError) {
            self.responses.push_back(Err(err));
        }
    }

    impl SpiceTransport for FakeTransport {
        fn send(&mut self, packet: &[u8]) -> Result<Vec<u8>, SpiceError> {
            self.requests.push(packet.to_vec());
            self.responses
                .pop_front()
                .unwrap_or_else(|| Err(SpiceError::Transport("missing fake response".to_string())))
        }
    }

    fn sample_options(access_code_mode: AccessCodeMode, offline: bool) -> RuntimeOptions {
        RuntimeOptions {
            dll_path: PathBuf::from("aimeio.dll"),
            api_host: "127.0.0.1".to_string(),
            api_port: 1337,
            api_pass: String::new(),
            debug: true,
            offline,
            cam_id: 0,
            show_window: false,
            list_cameras: false,
            unit_no: 0,
            interval: Duration::from_millis(200),
            access_code_mode,
        }
    }

    #[test]
    fn logs_first_detection_once_for_same_felica_card() {
        let options = sample_options(AccessCodeMode::Idm, false);
        let mut engine = ReaderEngine::new(options);
        let mut reporter = RecordingReporter::default();
        let mut spice = SpiceApiClient::new(FakeTransport::default());
        let first_id = spice.request_id;
        spice.transport.push_ok(first_id);
        spice.transport.push_ok(first_id + 1);

        engine
            .process_detection(
                Some(DetectedCard::Felica(FelicaIdm(0x0123123123123123))),
                &mut spice,
                &mut reporter,
            )
            .unwrap();
        engine
            .process_detection(
                Some(DetectedCard::Felica(FelicaIdm(0x0123123123123123))),
                &mut spice,
                &mut reporter,
            )
            .unwrap();

        assert_eq!(
            reporter
                .info_messages
                .iter()
                .filter(|message| message.contains("FeliCa IDm detected"))
                .count(),
            1
        );
        assert_eq!(
            reporter
                .info_messages
                .iter()
                .filter(|message| message.contains("Forwarded FeliCa card"))
                .count(),
            1
        );
    }

    #[test]
    fn logs_card_removed_when_card_disappears() {
        let options = sample_options(AccessCodeMode::Idm, false);
        let mut engine = ReaderEngine::new(options);
        let mut reporter = RecordingReporter::default();
        let mut spice = SpiceApiClient::new(FakeTransport::default());
        let request_id = spice.request_id;
        spice.transport.push_ok(request_id);

        engine
            .process_detection(
                Some(DetectedCard::Felica(FelicaIdm(0x0123123123123123))),
                &mut spice,
                &mut reporter,
            )
            .unwrap();
        engine
            .process_detection(None, &mut spice, &mut reporter)
            .unwrap();

        assert!(
            reporter
                .info_messages
                .iter()
                .any(|msg| msg == "Card removed.")
        );
    }

    #[test]
    fn reject_mode_logs_rejection_without_forwarding() {
        let options = sample_options(AccessCodeMode::Reject, false);
        let mut engine = ReaderEngine::new(options);
        let mut reporter = RecordingReporter::default();
        let mut spice = SpiceApiClient::new(FakeTransport::default());

        engine
            .process_detection(
                Some(DetectedCard::AccessCode(AccessCodeBcd([
                    0x00, 0x08, 0x19, 0x29, 0x22, 0x04, 0x73, 0x89, 0x31, 0x55,
                ]))),
                &mut spice,
                &mut reporter,
            )
            .unwrap();

        assert!(
            reporter
                .info_messages
                .iter()
                .any(|msg| msg.contains("not forwarded"))
        );
        assert!(
            !reporter
                .info_messages
                .iter()
                .any(|msg| msg.contains("Forwarded"))
        );
    }

    #[test]
    fn invalid_access_code_logs_restore_failure() {
        let options = sample_options(AccessCodeMode::Idm, false);
        let mut engine = ReaderEngine::new(options);
        let mut reporter = RecordingReporter::default();
        let mut spice = SpiceApiClient::new(FakeTransport::default());

        engine
            .process_detection(
                Some(DetectedCard::AccessCode(AccessCodeBcd([
                    0x0A, 0x08, 0x19, 0x29, 0x22, 0x04, 0x73, 0x89, 0x31, 0x55,
                ]))),
                &mut spice,
                &mut reporter,
            )
            .unwrap();

        assert!(
            reporter
                .info_messages
                .iter()
                .any(|msg| msg.contains("Failed to restore Aime Access Code"))
        );
    }

    #[test]
    fn offline_mode_ignores_forward_error() {
        let options = sample_options(AccessCodeMode::Idm, true);
        let mut engine = ReaderEngine::new(options);
        let mut reporter = RecordingReporter::default();
        let mut transport = FakeTransport::default();
        transport.push_err(SpiceError::Transport("boom".to_string()));
        let mut spice = SpiceApiClient::new(transport);

        engine
            .process_detection(
                Some(DetectedCard::Felica(FelicaIdm(0x0123123123123123))),
                &mut spice,
                &mut reporter,
            )
            .unwrap();

        assert!(
            reporter
                .info_messages
                .iter()
                .any(|msg| msg.contains("Ignoring Spice2x API error"))
        );
    }

    #[test]
    fn online_mode_propagates_forward_error() {
        let options = sample_options(AccessCodeMode::Idm, false);
        let mut engine = ReaderEngine::new(options);
        let mut reporter = RecordingReporter::default();
        let mut transport = FakeTransport::default();
        transport.push_err(SpiceError::Transport("boom".to_string()));
        let mut spice = SpiceApiClient::new(transport);

        let err = engine
            .process_detection(
                Some(DetectedCard::Felica(FelicaIdm(0x0123123123123123))),
                &mut spice,
                &mut reporter,
            )
            .unwrap_err();

        assert!(err.to_string().contains("failed to forward FeliCa card"));
    }

    #[test]
    fn switching_cards_logs_each_detection() {
        let options = sample_options(AccessCodeMode::Idm, false);
        let mut engine = ReaderEngine::new(options);
        let mut reporter = RecordingReporter::default();
        let mut spice = SpiceApiClient::new(FakeTransport::default());
        let first_id = spice.request_id;
        spice.transport.push_ok(first_id);
        spice.transport.push_ok(first_id + 1);

        engine
            .process_detection(
                Some(DetectedCard::Felica(FelicaIdm(0x0123123123123123))),
                &mut spice,
                &mut reporter,
            )
            .unwrap();
        engine
            .process_detection(
                Some(DetectedCard::Felica(FelicaIdm(0x0100000000000001))),
                &mut spice,
                &mut reporter,
            )
            .unwrap();

        assert_eq!(
            reporter
                .info_messages
                .iter()
                .filter(|message| message.contains("FeliCa IDm detected"))
                .count(),
            2
        );
    }
}
