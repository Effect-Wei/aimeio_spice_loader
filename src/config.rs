use clap::{ArgAction, Parser, ValueEnum};
use std::env;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::NamedTempFile;

use crate::error::ConfigError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum AccessCodeMode {
    Reject,
    Idm,
}

impl AccessCodeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reject => "reject",
            Self::Idm => "idm",
        }
    }

    pub fn rejection_message(self) -> &'static str {
        match self {
            Self::Reject => {
                "Aime Access Code was detected but not forwarded. Use --access-code-mode idm to restore the decimal Access Code back into the original FeliCa IDm."
            }
            Self::Idm => {
                "Aime Access Code was detected but not forwarded. The 10-byte BCD payload could not be restored into a valid FeliCa IDm."
            }
        }
    }
}

#[derive(Debug, Parser)]
#[command(name = "aimeio_spice_loader")]
#[command(
    about = "Load aimeio.dll (or a custom aimeio-compatible DLL) and forward detected cards to the Spice2x TCP/JSON API."
)]
struct CliArgs {
    #[arg(
        long,
        value_name = "path",
        help_heading = "DLL",
        help = "Path to aimeio.dll or another aimeio-compatible DLL"
    )]
    dll: Option<PathBuf>,

    #[arg(
        long,
        value_name = "host",
        default_value = "127.0.0.1",
        help_heading = "Spice2x",
        help = "Spice2x API host"
    )]
    api_host: String,

    #[arg(
        long,
        value_name = "port",
        default_value_t = 1337,
        help_heading = "Spice2x",
        help = "Spice2x API port"
    )]
    api_port: u16,

    #[arg(
        long,
        value_name = "pass",
        default_value = "",
        hide_default_value = true,
        help_heading = "Spice2x",
        help = "Spice2x API password"
    )]
    api_pass: String,

    #[arg(
        long,
        action = ArgAction::SetTrue,
        help_heading = "Debug",
        help = "Enable verbose debug logging"
    )]
    debug: bool,

    #[arg(
        long,
        action = ArgAction::SetTrue,
        help_heading = "Spice2x",
        help = "Continue running when Spice2x API handshake/card.insert fails"
    )]
    offline: bool,

    #[arg(
        long,
        value_name = "id",
        default_value_t = 0,
        help_heading = "DLL",
        help = "Camera ID written into the temporary aimeio_spice_loader-*.ini"
    )]
    cam_id: i32,

    #[arg(
        long,
        action = ArgAction::SetTrue,
        help_heading = "DLL",
        help = "Enable the debug camera window"
    )]
    show_window: bool,

    #[arg(
        long,
        action = ArgAction::SetTrue,
        help_heading = "DLL",
        help = "Ask the DLL to print available cameras during init"
    )]
    list_cameras: bool,

    #[arg(
        long = "unit",
        value_name = "id",
        default_value_t = 0,
        help_heading = "Reader",
        help = "Reader unit number passed to the DLL and Spice2x API"
    )]
    unit_no: u8,

    #[arg(
        long,
        value_name = "ms",
        default_value_t = 200,
        value_parser = clap::value_parser!(u64).range(100..),
        help_heading = "Reader",
        help = "Loop interval for DLL poll trigger + card read/forward (minimum 100)"
    )]
    interval_ms: u64,

    #[arg(
        long,
        value_enum,
        default_value_t = AccessCodeMode::Idm,
        help_heading = "Reader",
        help = "How Aime Access Code results are handled"
    )]
    access_code_mode: AccessCodeMode,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeOptions {
    pub dll_path: PathBuf,
    pub api_host: String,
    pub api_port: u16,
    pub api_pass: String,
    pub debug: bool,
    pub offline: bool,
    pub cam_id: i32,
    pub show_window: bool,
    pub list_cameras: bool,
    pub unit_no: u8,
    pub interval: Duration,
    pub access_code_mode: AccessCodeMode,
}

impl RuntimeOptions {
    pub fn parse() -> Result<Self, ConfigError> {
        let cli = CliArgs::parse();

        Ok(Self {
            dll_path: cli.dll.unwrap_or(default_dll_path()?),
            api_host: cli.api_host,
            api_port: cli.api_port,
            api_pass: cli.api_pass,
            debug: cli.debug,
            offline: cli.offline,
            cam_id: cli.cam_id,
            show_window: cli.show_window,
            list_cameras: cli.list_cameras,
            unit_no: cli.unit_no,
            interval: Duration::from_millis(cli.interval_ms),
            access_code_mode: cli.access_code_mode,
        })
    }
}

pub struct DllConfigFile {
    file: NamedTempFile,
}

impl DllConfigFile {
    pub fn create(options: &RuntimeOptions) -> Result<Self, ConfigError> {
        let mut file = NamedTempFile::with_prefix("aimeio_spice_loader-")?;
        let content = format!(
            "[aimeio]\r\ncamId={}\r\nlistCameras={}\r\nshowWindow={}\r\n",
            options.cam_id,
            bool_to_int(options.list_cameras),
            bool_to_int(options.show_window)
        );
        file.write_all(content.as_bytes())?;
        file.flush()?;
        Ok(Self { file })
    }

    pub fn path(&self) -> &Path {
        self.file.path()
    }
}

fn default_dll_path() -> Result<PathBuf, ConfigError> {
    let exe = env::current_exe().map_err(ConfigError::CurrentExe)?;
    let dir = exe
        .parent()
        .ok_or(ConfigError::MissingExecutableDirectory)?;
    Ok(dir.join("aimeio.dll"))
}

fn bool_to_int(value: bool) -> u8 {
    if value { 1 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::{AccessCodeMode, DllConfigFile, RuntimeOptions};
    use std::path::PathBuf;
    use std::time::Duration;

    fn sample_options() -> RuntimeOptions {
        RuntimeOptions {
            dll_path: PathBuf::from("aimeio.dll"),
            api_host: "127.0.0.1".to_string(),
            api_port: 1337,
            api_pass: String::new(),
            debug: false,
            offline: false,
            cam_id: 0,
            show_window: false,
            list_cameras: false,
            unit_no: 0,
            interval: Duration::from_millis(200),
            access_code_mode: AccessCodeMode::Idm,
        }
    }

    #[test]
    fn creates_unique_temp_config_paths() {
        let options = sample_options();
        let config_one = DllConfigFile::create(&options).unwrap();
        let config_two = DllConfigFile::create(&options).unwrap();

        assert_ne!(config_one.path(), config_two.path());
        assert!(config_one.path().exists());
        assert!(config_two.path().exists());
    }

    #[test]
    fn removes_temp_config_on_drop() {
        let path = {
            let config = DllConfigFile::create(&sample_options()).unwrap();
            let path = config.path().to_path_buf();
            assert!(path.exists());
            path
        };

        assert!(!path.exists());
    }

    #[test]
    fn access_code_mode_descriptions_match_expected() {
        assert_eq!(AccessCodeMode::Reject.as_str(), "reject");
        assert_eq!(AccessCodeMode::Idm.as_str(), "idm");
    }
}
