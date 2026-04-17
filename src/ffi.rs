use std::path::{Path, PathBuf};

use libloading::{Library, Symbol};

use crate::card::{AccessCodeBcd, DetectedCard, FelicaIdm};
use crate::error::DllError;

pub type Hresult = i32;

pub const S_OK: Hresult = 0;
const S_FALSE: Hresult = 1;
const E_INVALIDARG: Hresult = 0x80070057_u32 as i32;
const E_HANDLE: Hresult = 0x80070006_u32 as i32;
const E_FAIL: Hresult = 0x80004005_u32 as i32;
const ERROR_TIMEOUT: Hresult = 0x800705B4_u32 as i32;

type GetApiVersionFn = unsafe extern "C" fn() -> u16;
type InitFn = unsafe extern "C" fn() -> Hresult;
type PollFn = unsafe extern "C" fn(u8) -> Hresult;
type GetAimeIdFn = unsafe extern "C" fn(u8, *mut u8, usize) -> Hresult;
type GetFelicaIdFn = unsafe extern "C" fn(u8, *mut u64) -> Hresult;
type RadioFn = unsafe extern "C" fn(u8) -> Hresult;

const SYMBOL_GET_API_VERSION: &[u8] = b"aime_io_get_api_version\0";
const SYMBOL_INIT: &[u8] = b"aime_io_init\0";
const SYMBOL_POLL: &[u8] = b"aime_io_nfc_poll\0";
const SYMBOL_GET_AIME_ID: &[u8] = b"aime_io_nfc_get_aime_id\0";
const SYMBOL_GET_FELICA_ID: &[u8] = b"aime_io_nfc_get_felica_id\0";
const SYMBOL_RADIO_ON: &[u8] = b"aime_io_nfc_radio_on\0";

pub struct AimeDll {
    _library: Library,
    get_api_version_fn: GetApiVersionFn,
    init_fn: InitFn,
    poll_fn: PollFn,
    get_aime_id_fn: GetAimeIdFn,
    get_felica_id_fn: GetFelicaIdFn,
    radio_on_fn: RadioFn,
}

impl AimeDll {
    pub fn load(path: &Path) -> Result<Self, DllError> {
        let path_buf = PathBuf::from(path);
        let library = unsafe { Library::new(path) }.map_err(|_| DllError::LoadLibrary {
            path: path_buf.clone(),
        })?;

        let get_api_version_fn =
            load_symbol(&library, SYMBOL_GET_API_VERSION, "aime_io_get_api_version")?;
        let init_fn = load_symbol(&library, SYMBOL_INIT, "aime_io_init")?;
        let poll_fn = load_symbol(&library, SYMBOL_POLL, "aime_io_nfc_poll")?;
        let get_aime_id_fn = load_symbol(&library, SYMBOL_GET_AIME_ID, "aime_io_nfc_get_aime_id")?;
        let get_felica_id_fn =
            load_symbol(&library, SYMBOL_GET_FELICA_ID, "aime_io_nfc_get_felica_id")?;
        let radio_on_fn = load_symbol(&library, SYMBOL_RADIO_ON, "aime_io_nfc_radio_on")?;

        Ok(Self {
            _library: library,
            get_api_version_fn,
            init_fn,
            poll_fn,
            get_aime_id_fn,
            get_felica_id_fn,
            radio_on_fn,
        })
    }

    pub fn api_version(&self) -> Result<u16, DllError> {
        Ok(unsafe { (self.get_api_version_fn)() })
    }

    pub fn init(&self) -> Result<Hresult, DllError> {
        Ok(unsafe { (self.init_fn)() })
    }

    pub fn poll(&self, unit_no: u8) -> Result<Hresult, DllError> {
        Ok(unsafe { (self.poll_fn)(unit_no) })
    }

    pub fn radio_on(&self, unit_no: u8) -> Result<Hresult, DllError> {
        Ok(unsafe { (self.radio_on_fn)(unit_no) })
    }

    pub fn read_current_card(&self, unit_no: u8) -> Result<Option<DetectedCard>, DllError> {
        let mut aime_id = [0u8; 10];
        let aime_hr =
            unsafe { (self.get_aime_id_fn)(unit_no, aime_id.as_mut_ptr(), aime_id.len()) };
        let mut felica_id = 0u64;
        let felica_hr = unsafe { (self.get_felica_id_fn)(unit_no, &mut felica_id) };

        match (aime_hr, felica_hr) {
            // Prefer the raw FeliCa IDm when both APIs appear valid.
            (_, S_OK) => Ok(Some(DetectedCard::Felica(FelicaIdm(felica_id)))),
            (S_OK, S_FALSE) => Ok(Some(DetectedCard::AccessCode(AccessCodeBcd(aime_id)))),
            (S_FALSE, S_FALSE) => Ok(None),
            (_, error) if error != S_FALSE && error != S_OK => Err(DllError::ReadCardOperation {
                operation: "aime_io_nfc_get_felica_id",
                hr: error,
            }),
            (error, _) => Err(DllError::ReadCardOperation {
                operation: "aime_io_nfc_get_aime_id",
                hr: error,
            }),
        }
    }
}

fn load_symbol<T: Copy>(
    library: &Library,
    symbol_name: &[u8],
    label: &'static str,
) -> Result<T, DllError> {
    let symbol: Symbol<T> =
        unsafe { library.get(symbol_name) }.map_err(|source| DllError::LoadSymbol {
            symbol: label,
            source,
        })?;

    Ok(*symbol)
}

pub fn describe_hresult(hr: Hresult) -> String {
    let meaning = match hr {
        S_OK => "S_OK",
        S_FALSE => "S_FALSE (NotPresent)",
        E_INVALIDARG => "E_INVALIDARG",
        E_HANDLE => "E_HANDLE",
        E_FAIL => "E_FAIL",
        ERROR_TIMEOUT => "ERROR_TIMEOUT",
        _ => "UNKNOWN",
    };

    format!("{meaning} (0x{:08X})", hr as u32)
}
