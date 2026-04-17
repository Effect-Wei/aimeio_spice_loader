use std::io;
use std::path::PathBuf;

use libloading::Error as LibLoadingError;
use thiserror::Error;

use crate::ffi::Hresult;

#[derive(Debug, Error)]
pub enum AppError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Card(#[from] CardError),
    #[error(transparent)]
    Dll(#[from] DllError),
    #[error(transparent)]
    Spice(#[from] SpiceError),
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot locate current executable: {0}")]
    CurrentExe(io::Error),
    #[error("cannot determine executable directory")]
    MissingExecutableDirectory,
    #[error("failed to create temporary DLL config: {0}")]
    TempFile(#[from] io::Error),
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CardError {
    #[cfg(test)]
    #[error("Access Code decimal string is empty")]
    EmptyAccessCode,
    #[cfg(test)]
    #[error("Access Code decimal string must be 20 digits or fewer, got {len} digits")]
    AccessCodeTooLong { len: usize },
    #[cfg(test)]
    #[error("Access Code decimal string contains non-digit character at index {index}: {ch:?}")]
    NonDigitAccessCode { index: usize, ch: char },
    #[cfg(test)]
    #[error("failed to parse Access Code decimal as u64: {details}")]
    AccessCodeParse { details: String },
    #[error("Access Code decimal string is too large to fit in u64")]
    AccessCodeOverflow,
    #[error("byte {index} has invalid BCD high nibble: 0x{value:X}")]
    InvalidBcdHighNibble { index: usize, value: u8 },
    #[error("byte {index} has invalid BCD low nibble: 0x{value:X}")]
    InvalidBcdLowNibble { index: usize, value: u8 },
    #[cfg(test)]
    #[error("expected a 16-character hex IDm, got {len} characters")]
    InvalidIdmHexLength { len: usize },
    #[cfg(test)]
    #[error("invalid hex byte at offset {offset}: {value}")]
    InvalidIdmHexByte { offset: usize, value: String },
    #[error("unsupported Konami card prefix {first:02X}{second:02X}")]
    UnsupportedKonamiPrefix { first: u8, second: u8 },
    #[error("failed to initialize Konami 3DES cipher: {0}")]
    KonamiCipherInit(String),
    #[error("Konami 3DES encryption failed: {0}")]
    KonamiEncrypt(String),
}

#[derive(Debug, Error)]
pub enum DllError {
    #[error("failed to load DLL: {path}")]
    LoadLibrary { path: PathBuf },
    #[error("failed to load DLL symbol {symbol}: {source}")]
    LoadSymbol {
        symbol: &'static str,
        source: LibLoadingError,
    },
    #[error("{operation} failed: HRESULT 0x{hr:08X}")]
    OperationFailed {
        operation: &'static str,
        hr: Hresult,
    },
    #[error("{operation} returned an invalid card state: HRESULT 0x{hr:08X}")]
    ReadCardOperation {
        operation: &'static str,
        hr: Hresult,
    },
}

#[derive(Debug, Error)]
pub enum SpiceError {
    #[error("failed to encode Spice2x request: {0}")]
    EncodeRequest(serde_json::Error),
    #[error("failed to decode Spice2x response: {0}")]
    DecodeResponse(serde_json::Error),
    #[error("Spice2x API transport failed: {0}")]
    Transport(String),
    #[error("Spice2x API response is missing uint64 id")]
    MissingResponseId,
    #[error("Spice2x response id mismatch: expected {expected}, got {actual}")]
    ResponseIdMismatch { expected: u64, actual: u64 },
    #[error("Spice2x response is missing errors array")]
    MissingErrorsArray,
    #[error("Spice2x returned errors: {0}")]
    ResponseErrors(String),
    #[error("Spice2x API handshake failed: {0}")]
    Handshake(String),
    #[error("failed to forward {card_label} to Spice2x: {source}")]
    ForwardCard {
        card_label: &'static str,
        source: Box<SpiceError>,
    },
}

impl SpiceError {
    pub fn handshake(error: SpiceError) -> Self {
        Self::Handshake(error.to_string())
    }

    pub fn forward_card(card_label: &'static str, error: SpiceError) -> Self {
        Self::ForwardCard {
            card_label,
            source: Box::new(error),
        }
    }
}
