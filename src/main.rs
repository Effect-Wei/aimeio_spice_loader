#[cfg(not(windows))]
compile_error!("aimeio_spice_loader currently supports Windows only.");

mod card;
mod config;
mod error;
mod ffi;
mod reader;
mod reporter;
mod spice;

use std::env;

use config::{DllConfigFile, RuntimeOptions};
use error::{AppError, DllError};
use ffi::{AimeDll, Hresult, S_OK, describe_hresult};
use reader::ReaderEngine;
use reporter::{ConsoleReporter, Reporter};
use spice::{SpiceApiClient, TcpSpiceTransport};

fn main() {
    let options = match RuntimeOptions::parse() {
        Ok(options) => options,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };

    let mut reporter = ConsoleReporter::new(options.debug);

    if let Err(err) = run(options, &mut reporter) {
        reporter.error(&format!("{err}"));
        std::process::exit(1);
    }
}

fn run(options: RuntimeOptions, reporter: &mut dyn Reporter) -> Result<(), AppError> {
    let config = DllConfigFile::create(&options)?;
    set_dll_config_path(config.path());
    log_startup_summary(&options, config.path().display().to_string(), reporter);

    let dll = AimeDll::load(&options.dll_path)?;
    let transport = TcpSpiceTransport::new(
        options.api_host.clone(),
        options.api_port,
        options.api_pass.clone(),
    );
    let mut spice = SpiceApiClient::new(transport);

    initialize_dll(&dll, options.unit_no, reporter)?;
    handshake_spice(&mut spice, options.offline, reporter)?;

    reporter.info("AimeIO Loader initialized. Starting card read loop...");
    let mut engine = ReaderEngine::new(options.clone());
    engine.run_loop(&dll, &mut spice, reporter)
}

fn set_dll_config_path(path: &std::path::Path) {
    // The DLL looks up its config path from this environment variable, so it must
    // be set before the library is initialized.
    unsafe {
        env::set_var("SEGATOOLS_CONFIG_PATH", path);
    }
}

fn log_startup_summary(options: &RuntimeOptions, config_path: String, reporter: &mut dyn Reporter) {
    reporter.debug(&format!("DLL path: {}", options.dll_path.display()));
    reporter.debug(&format!("Config path: {config_path}"));
    reporter.debug(&format!(
        "Spice2x API: {}:{}{}",
        options.api_host,
        options.api_port,
        if options.api_pass.is_empty() {
            " (no password)"
        } else {
            " (password set)"
        }
    ));
    reporter.debug(&format!("offline={}", options.offline));
    reporter.debug(&format!(
        "camId={}, showWindow={}, listCameras={}, accessCodeMode={}",
        options.cam_id,
        options.show_window,
        options.list_cameras,
        options.access_code_mode.as_str()
    ));
}

fn initialize_dll(dll: &AimeDll, unit_no: u8, reporter: &mut dyn Reporter) -> Result<(), AppError> {
    reporter.debug(&format!("DLL API version: 0x{:04X}", dll.api_version()?));

    let init_hr = dll.init()?;
    log_hresult("aime_io_init", init_hr, reporter);
    ensure_hresult_success("DLL initialization", init_hr)?;

    let radio_hr = dll.radio_on(unit_no)?;
    log_hresult("aime_io_nfc_radio_on", radio_hr, reporter);
    ensure_hresult_success("DLL radio enable", radio_hr)?;

    Ok(())
}

fn handshake_spice(
    spice: &mut SpiceApiClient<TcpSpiceTransport>,
    offline: bool,
    reporter: &mut dyn Reporter,
) -> Result<(), AppError> {
    match spice.handshake() {
        Ok(response) => reporter.debug(&format!("Spice2x API handshake ok: {response}")),
        Err(err) if offline => reporter.info(&format!(
            "Spice2x API handshake failed, continuing in offline mode: {err}"
        )),
        Err(err) => return Err(err.into()),
    }

    Ok(())
}

fn ensure_hresult_success(operation: &'static str, hr: Hresult) -> Result<(), AppError> {
    if hr == S_OK {
        Ok(())
    } else {
        Err(DllError::OperationFailed { operation, hr }.into())
    }
}

fn log_hresult(label: &str, hr: Hresult, reporter: &mut dyn Reporter) {
    reporter.debug(&format!("{label} -> {}", describe_hresult(hr)));
}
