use cbc::Encryptor;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockEncryptMut, KeyIvInit};
use des::TdesEde3;

use crate::error::CardError;

const KONAMI_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKLMNPRSTUWXYZ";
const KONAMI_RAW_KEY: &[u8; 24] = b"?I'llB2c.YouXXXeMeHaYpy!";
const KONAMI_IV: [u8; 8] = [0; 8];

type TdesCbcEnc = Encryptor<TdesEde3>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessCodeBcd(pub [u8; 10]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FelicaIdm(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DetectedCard {
    AccessCode(AccessCodeBcd),
    Felica(FelicaIdm),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedCard {
    AccessCode {
        access_code: AccessCodeBcd,
        restored_idm: Result<FelicaIdm, CardError>,
    },
    Felica {
        idm: FelicaIdm,
    },
}

impl AccessCodeBcd {
    #[cfg(test)]
    pub fn to_decimal_string(self) -> Result<String, CardError> {
        let mut decimal = String::with_capacity(20);

        for (index, byte) in self.0.iter().copied().enumerate() {
            let (high, low) = decode_bcd_byte(index, byte)?;
            decimal.push((b'0' + high) as char);
            decimal.push((b'0' + low) as char);
        }

        Ok(decimal)
    }

    pub fn to_felica_idm(self) -> Result<FelicaIdm, CardError> {
        let mut value = 0u64;

        for (index, byte) in self.0.iter().copied().enumerate() {
            let (high, low) = decode_bcd_byte(index, byte)?;
            value = append_decimal_digit(value, high)?;
            value = append_decimal_digit(value, low)?;
        }

        Ok(FelicaIdm(value))
    }

    pub fn to_hex(self) -> String {
        format_hex(&self.0)
    }
}

impl FelicaIdm {
    pub fn to_hex(self) -> String {
        format!("{:016X}", self.0)
    }

    #[cfg(test)]
    pub fn from_access_code_decimal(access_code: &str) -> Result<Self, CardError> {
        let decimal = access_code.trim();

        if decimal.is_empty() {
            return Err(CardError::EmptyAccessCode);
        }

        if decimal.len() > 20 {
            return Err(CardError::AccessCodeTooLong { len: decimal.len() });
        }

        if let Some((index, ch)) = decimal.char_indices().find(|(_, ch)| !ch.is_ascii_digit()) {
            return Err(CardError::NonDigitAccessCode { index, ch });
        }

        decimal
            .parse::<u64>()
            .map(Self)
            .map_err(|err| CardError::AccessCodeParse {
                details: err.to_string(),
            })
    }

    #[cfg(test)]
    pub fn from_hex(input: &str) -> Result<Self, CardError> {
        let bytes = parse_hex_8(input)?;
        Ok(Self(u64::from_be_bytes(bytes)))
    }

    pub fn konami_card_number(self) -> Result<String, CardError> {
        let uid = self.0.to_be_bytes();
        let card_type = konami_card_type(&uid)?;
        let encrypted = konami_encrypt_reversed(uid)?;

        let mut values = split_five_bit_groups(encrypted);
        values.truncate(13);
        values.resize(16, 0);

        values[0] ^= card_type;
        values[13] = 1;

        for i in 1..14 {
            values[i] ^= values[i - 1];
        }

        values[14] = card_type;
        values[15] = konami_checksum(&values[..15]);

        Ok(values
            .iter()
            .map(|&value| KONAMI_ALPHABET[value as usize] as char)
            .collect())
    }
}

impl ResolvedCard {
    pub fn from_detected(card: DetectedCard) -> Self {
        match card {
            DetectedCard::AccessCode(access_code) => Self::AccessCode {
                access_code,
                restored_idm: access_code.to_felica_idm(),
            },
            DetectedCard::Felica(idm) => Self::Felica { idm },
        }
    }

    pub fn forward_idm(&self) -> Result<FelicaIdm, CardError> {
        match self {
            Self::AccessCode { restored_idm, .. } => restored_idm.clone(),
            Self::Felica { idm } => Ok(*idm),
        }
    }
}

pub fn format_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(hex_digit(byte >> 4));
        out.push(hex_digit(byte & 0x0F));
    }
    out
}

#[cfg(test)]
fn parse_hex_8(input: &str) -> Result<[u8; 8], CardError> {
    let trimmed = input.trim();
    if trimmed.len() != 16 {
        return Err(CardError::InvalidIdmHexLength { len: trimmed.len() });
    }

    let mut out = [0u8; 8];
    for i in 0..8 {
        let byte_str = &trimmed[i * 2..i * 2 + 2];
        out[i] = u8::from_str_radix(byte_str, 16).map_err(|_| CardError::InvalidIdmHexByte {
            offset: i * 2,
            value: byte_str.to_string(),
        })?;
    }

    Ok(out)
}

fn konami_card_type(uid: &[u8; 8]) -> Result<u8, CardError> {
    if uid[0] == 0xE0 && uid[1] == 0x04 {
        Ok(1)
    } else if uid[0] == 0x01 {
        Ok(2)
    } else {
        Err(CardError::UnsupportedKonamiPrefix {
            first: uid[0],
            second: uid[1],
        })
    }
}

fn konami_encrypt_reversed(uid: [u8; 8]) -> Result<[u8; 8], CardError> {
    let mut key = [0u8; 24];
    for (dst, src) in key.iter_mut().zip(KONAMI_RAW_KEY.iter().copied()) {
        *dst = src.wrapping_mul(2);
    }

    let mut block = uid;
    block.reverse();

    let cipher = TdesCbcEnc::new_from_slices(&key, &KONAMI_IV)
        .map_err(|err| CardError::KonamiCipherInit(err.to_string()))?;
    let msg_len = block.len();
    let encrypted = cipher
        .encrypt_padded_mut::<NoPadding>(&mut block, msg_len)
        .map_err(|err| CardError::KonamiEncrypt(err.to_string()))?;

    let mut out = [0u8; 8];
    out.copy_from_slice(encrypted);
    Ok(out)
}

fn split_five_bit_groups(input: [u8; 8]) -> Vec<u8> {
    let mut buffer = 0u16;
    let mut buffered_bits = 0usize;
    let mut out = Vec::with_capacity(13);

    for byte in input {
        buffer = (buffer << 8) | u16::from(byte);
        buffered_bits += 8;

        while buffered_bits >= 5 {
            buffered_bits -= 5;
            out.push(((buffer >> buffered_bits) & 0x1F) as u8);
            buffer &= (1u16 << buffered_bits) - 1;
        }
    }

    if buffered_bits > 0 {
        out.push(((buffer << (5 - buffered_bits)) & 0x1F) as u8);
    }

    out
}

fn konami_checksum(values: &[u8]) -> u8 {
    let mut sum = 0u32;
    for (index, value) in values.iter().copied().enumerate() {
        sum += u32::from(value) * ((index as u32 % 3) + 1);
    }

    while sum > 31 {
        sum = (sum >> 5) + (sum & 31);
    }

    sum as u8
}

fn append_decimal_digit(value: u64, digit: u8) -> Result<u64, CardError> {
    value
        .checked_mul(10)
        .and_then(|value| value.checked_add(u64::from(digit)))
        .ok_or(CardError::AccessCodeOverflow)
}

fn decode_bcd_byte(index: usize, byte: u8) -> Result<(u8, u8), CardError> {
    let high = byte >> 4;
    let low = byte & 0x0F;

    if high > 9 {
        return Err(CardError::InvalidBcdHighNibble { index, value: high });
    }

    if low > 9 {
        return Err(CardError::InvalidBcdLowNibble { index, value: low });
    }

    Ok((high, low))
}

fn hex_digit(value: u8) -> char {
    match value {
        0..=9 => (b'0' + value) as char,
        10..=15 => (b'A' + (value - 10)) as char,
        _ => '?',
    }
}

#[cfg(test)]
mod tests {
    use super::{AccessCodeBcd, DetectedCard, FelicaIdm, ResolvedCard};
    use crate::error::CardError;

    const SAMPLE_IDM: FelicaIdm = FelicaIdm(0x0123123123123123);
    const SAMPLE_IDM_HEX: &str = "0123123123123123";
    const SAMPLE_ACCESS_CODE_DECIMAL: &str = "00081929220473893155";
    const SAMPLE_ACCESS_CODE_BCD: AccessCodeBcd =
        AccessCodeBcd([0x00, 0x08, 0x19, 0x29, 0x22, 0x04, 0x73, 0x89, 0x31, 0x55]);

    #[test]
    fn sample_idm_decimal_expression_matches_expected() {
        assert_eq!(SAMPLE_IDM.0.to_string(), "81929220473893155");
        assert_eq!(format!("{:020}", SAMPLE_IDM.0), SAMPLE_ACCESS_CODE_DECIMAL);
        assert_eq!(SAMPLE_IDM.to_hex(), SAMPLE_IDM_HEX);
    }

    #[test]
    fn restores_decimal_access_code_from_bcd_bytes() {
        assert_eq!(
            SAMPLE_ACCESS_CODE_BCD.to_decimal_string().unwrap(),
            SAMPLE_ACCESS_CODE_DECIMAL
        );
    }

    #[test]
    fn restores_idm_hex_from_decimal_access_code() {
        assert_eq!(
            FelicaIdm::from_access_code_decimal(SAMPLE_ACCESS_CODE_DECIMAL)
                .unwrap()
                .to_hex(),
            SAMPLE_IDM_HEX
        );
    }

    #[test]
    fn restores_idm_hex_directly_from_bcd_bytes() {
        assert_eq!(
            SAMPLE_ACCESS_CODE_BCD.to_felica_idm().unwrap().to_hex(),
            SAMPLE_IDM_HEX
        );
    }

    #[test]
    fn resolves_access_code_into_felica_card() {
        let resolved =
            ResolvedCard::from_detected(DetectedCard::AccessCode(SAMPLE_ACCESS_CODE_BCD));
        assert_eq!(resolved.forward_idm().unwrap(), SAMPLE_IDM);
    }

    #[test]
    fn restores_konami_card_number_for_sample_idm() {
        assert_eq!(SAMPLE_IDM.konami_card_number().unwrap(), "MBPGHL5BS468892R");
    }

    #[test]
    fn rejects_invalid_bcd_high_digit() {
        let err = AccessCodeBcd([0xA0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            .to_decimal_string()
            .unwrap_err();
        assert!(matches!(err, CardError::InvalidBcdHighNibble { .. }));
    }

    #[test]
    fn rejects_invalid_bcd_low_digit() {
        let err = AccessCodeBcd([0x0A, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            .to_decimal_string()
            .unwrap_err();
        assert!(matches!(err, CardError::InvalidBcdLowNibble { .. }));
    }

    #[test]
    fn rejects_overlong_decimal_access_code() {
        let err = FelicaIdm::from_access_code_decimal("123456789012345678901").unwrap_err();
        assert!(matches!(err, CardError::AccessCodeTooLong { .. }));
    }

    #[test]
    fn rejects_nondigit_decimal_access_code() {
        let err = FelicaIdm::from_access_code_decimal("12A").unwrap_err();
        assert!(matches!(err, CardError::NonDigitAccessCode { .. }));
    }

    #[test]
    fn rejects_hex_with_invalid_length() {
        let err = FelicaIdm::from_hex("1234").unwrap_err();
        assert!(matches!(err, CardError::InvalidIdmHexLength { .. }));
    }

    #[test]
    fn rejects_hex_with_invalid_digit() {
        let err = FelicaIdm::from_hex("0123456789ABCDEG").unwrap_err();
        assert!(matches!(err, CardError::InvalidIdmHexByte { .. }));
    }

    #[test]
    fn rejects_unsupported_konami_prefix() {
        let err = FelicaIdm(0x9900000000000000)
            .konami_card_number()
            .unwrap_err();
        assert!(matches!(err, CardError::UnsupportedKonamiPrefix { .. }));
    }

    #[test]
    fn rejects_access_code_that_overflows_u64() {
        let err = FelicaIdm::from_access_code_decimal("18446744073709551616").unwrap_err();
        assert!(matches!(err, CardError::AccessCodeParse { .. }));
    }
}
