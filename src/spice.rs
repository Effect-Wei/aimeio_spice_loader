use serde_json::{Value, json};

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::SpiceError;

const API_RESPONSE_LIMIT: usize = 64 * 1024;

#[derive(Clone)]
struct Rc4State {
    s: [u8; 256],
    i: usize,
    j: usize,
}

impl Rc4State {
    fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (i, slot) in s.iter_mut().enumerate() {
            *slot = i as u8;
        }

        let mut j = 0usize;
        for i in 0..256 {
            j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xFF;
            s.swap(i, j);
        }

        Self { s, i: 0, j: 0 }
    }

    fn apply(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            self.i = (self.i + 1) & 0xFF;
            self.j = (self.j + self.s[self.i] as usize) & 0xFF;
            self.s.swap(self.i, self.j);
            let key = self.s[(self.s[self.i] as usize + self.s[self.j] as usize) & 0xFF];
            *byte ^= key;
        }
    }
}

pub trait SpiceTransport {
    fn send(&mut self, packet: &[u8]) -> Result<Vec<u8>, SpiceError>;
}

pub struct SpiceApiClient<T: SpiceTransport> {
    pub(crate) transport: T,
    pub(crate) request_id: u64,
}

impl<T: SpiceTransport> SpiceApiClient<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            request_id: initial_request_id(),
        }
    }

    pub fn handshake(&mut self) -> Result<Value, SpiceError> {
        let request_id = self.next_request_id();
        let request = json!({
            "id": request_id,
            "module": "info",
            "function": "launcher",
            "params": [],
        });
        self.request_and_validate(&request, request_id)
            .map_err(SpiceError::handshake)
    }

    pub fn insert_card(&mut self, index: u8, card_id_hex: &str) -> Result<(), SpiceError> {
        let request_id = self.next_request_id();
        let request = json!({
            "id": request_id,
            "module": "card",
            "function": "insert",
            "params": [index, card_id_hex],
        });

        self.request_and_validate(&request, request_id).map(|_| ())
    }

    fn request_and_validate(
        &mut self,
        payload: &Value,
        request_id: u64,
    ) -> Result<Value, SpiceError> {
        let response = self.request(payload)?;
        validate_response(&response, request_id)?;
        Ok(response)
    }

    fn request(&mut self, payload: &Value) -> Result<Value, SpiceError> {
        let json_text = serde_json::to_vec(payload).map_err(SpiceError::EncodeRequest)?;
        let response = self.transport.send(&json_text)?;
        serde_json::from_slice(&response).map_err(SpiceError::DecodeResponse)
    }

    fn next_request_id(&mut self) -> u64 {
        let current = self.request_id;
        self.request_id = self.request_id.wrapping_add(1).max(1);
        current
    }
}

pub struct TcpSpiceTransport {
    host: String,
    port: u16,
    password: Vec<u8>,
    stream: Option<TcpStream>,
}

impl TcpSpiceTransport {
    pub fn new(host: String, port: u16, password: String) -> Self {
        Self {
            host,
            port,
            password: password.into_bytes(),
            stream: None,
        }
    }

    fn request_raw(&mut self, body: &[u8]) -> Result<Vec<u8>, SpiceError> {
        self.ensure_connected()?;

        let packet = encode_packet(body, &self.password);
        let stream = self.stream.as_mut().ok_or_else(|| {
            SpiceError::Transport("Spice2x API socket is not connected".to_string())
        })?;

        stream
            .write_all(&packet)
            .map_err(|err| SpiceError::Transport(format!("write to Spice2x API failed: {err}")))?;
        stream
            .flush()
            .map_err(|err| SpiceError::Transport(format!("flush to Spice2x API failed: {err}")))?;

        read_response(stream, &self.password).inspect_err(|_| {
            self.stream = None;
        })
    }

    fn ensure_connected(&mut self) -> Result<(), SpiceError> {
        if self.stream.is_some() {
            return Ok(());
        }

        let endpoint = format!("host {}, port {}", self.host, self.port);
        let stream = TcpStream::connect((self.host.as_str(), self.port)).map_err(|err| {
            SpiceError::Transport(format!(
                "failed to connect to Spice2x API at {endpoint}: {err}"
            ))
        })?;
        stream.set_nodelay(true).map_err(|err| {
            SpiceError::Transport(format!("failed to configure TCP_NODELAY: {err}"))
        })?;
        stream
            .set_read_timeout(Some(Duration::from_millis(1000)))
            .map_err(|err| {
                SpiceError::Transport(format!("failed to configure read timeout: {err}"))
            })?;
        stream
            .set_write_timeout(Some(Duration::from_millis(1000)))
            .map_err(|err| {
                SpiceError::Transport(format!("failed to configure write timeout: {err}"))
            })?;

        self.stream = Some(stream);
        Ok(())
    }
}

impl SpiceTransport for TcpSpiceTransport {
    fn send(&mut self, packet: &[u8]) -> Result<Vec<u8>, SpiceError> {
        self.request_raw(packet).or_else(|first_error| {
            self.stream = None;
            self.request_raw(packet).map_err(|second_error| {
                SpiceError::Transport(format!("{first_error}; reconnect failed: {second_error}"))
            })
        })
    }
}

fn encode_packet(body: &[u8], password: &[u8]) -> Vec<u8> {
    let mut packet = Vec::with_capacity(body.len() + 1);
    packet.extend_from_slice(body);
    packet.push(0);

    if !password.is_empty() {
        let mut cipher = Rc4State::new(password);
        cipher.apply(&mut packet);
    }

    packet
}

fn read_response<R: Read>(reader: &mut R, password: &[u8]) -> Result<Vec<u8>, SpiceError> {
    let mut response = Vec::with_capacity(256);
    let mut chunk = [0u8; 4096];
    let mut response_cipher = (!password.is_empty()).then(|| Rc4State::new(password));

    loop {
        let read = reader
            .read(&mut chunk)
            .map_err(|err| SpiceError::Transport(format!("read from Spice2x API failed: {err}")))?;
        if read == 0 {
            return Err(SpiceError::Transport(
                "Spice2x API closed the connection".to_string(),
            ));
        }

        let mut piece = chunk[..read].to_vec();
        if let Some(cipher) = response_cipher.as_mut() {
            cipher.apply(&mut piece);
        }

        response.extend_from_slice(&piece);
        if response.len() > API_RESPONSE_LIMIT {
            return Err(SpiceError::Transport(
                "Spice2x API response exceeded size limit".to_string(),
            ));
        }

        if response.last() == Some(&0) {
            response.pop();
            break;
        }
    }

    Ok(response)
}

fn validate_response(response: &Value, request_id: u64) -> Result<(), SpiceError> {
    let id = response
        .get("id")
        .and_then(Value::as_u64)
        .ok_or(SpiceError::MissingResponseId)?;
    if id != request_id {
        return Err(SpiceError::ResponseIdMismatch {
            expected: request_id,
            actual: id,
        });
    }

    let errors = response
        .get("errors")
        .and_then(Value::as_array)
        .ok_or(SpiceError::MissingErrorsArray)?;
    if errors.is_empty() {
        return Ok(());
    }

    let messages = errors
        .iter()
        .map(|value| value.as_str().unwrap_or("<non-string error>").to_string())
        .collect::<Vec<_>>();
    Err(SpiceError::ResponseErrors(messages.join(", ")))
}

fn initial_request_id() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mixed = now.as_secs() ^ u64::from(now.subsec_nanos());
    mixed.max(1)
}

#[cfg(test)]
mod tests {
    use super::{
        API_RESPONSE_LIMIT, SpiceApiClient, SpiceError, SpiceTransport, TcpSpiceTransport,
        encode_packet,
    };
    use serde_json::{Value, json};
    use std::collections::VecDeque;
    use std::io::{Cursor, Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[derive(Default)]
    struct FakeTransport {
        sent: Vec<Vec<u8>>,
        responses: VecDeque<Result<Vec<u8>, SpiceError>>,
    }

    impl FakeTransport {
        fn push_json_response(&mut self, value: Value) {
            self.responses
                .push_back(Ok(serde_json::to_vec(&value).unwrap()));
        }
    }

    impl SpiceTransport for FakeTransport {
        fn send(&mut self, packet: &[u8]) -> Result<Vec<u8>, SpiceError> {
            self.sent.push(packet.to_vec());
            self.responses
                .pop_front()
                .unwrap_or_else(|| Err(SpiceError::Transport("missing fake response".to_string())))
        }
    }

    #[test]
    fn handshake_sends_expected_request_shape() {
        let mut transport = FakeTransport::default();
        transport.push_json_response(json!({"id": 1, "errors": []}));
        let mut client = SpiceApiClient {
            transport,
            request_id: 1,
        };

        client.handshake().unwrap();

        let sent = &client.transport.sent[0];
        let value: Value = serde_json::from_slice(sent).unwrap();
        assert_eq!(value["module"], "info");
        assert_eq!(value["function"], "launcher");
        assert_eq!(value["params"], json!([]));
        assert_eq!(value["id"], 1);
    }

    #[test]
    fn insert_card_sends_expected_request_shape() {
        let mut transport = FakeTransport::default();
        transport.push_json_response(json!({"id": 7, "errors": []}));
        let mut client = SpiceApiClient {
            transport,
            request_id: 7,
        };

        client.insert_card(0, "0123456789ABCDEF").unwrap();

        let sent = &client.transport.sent[0];
        let value: Value = serde_json::from_slice(sent).unwrap();
        assert_eq!(value["module"], "card");
        assert_eq!(value["function"], "insert");
        assert_eq!(value["params"], json!([0, "0123456789ABCDEF"]));
        assert_eq!(value["id"], 7);
    }

    #[test]
    fn request_id_increments() {
        let mut transport = FakeTransport::default();
        transport.push_json_response(json!({"id": 11, "errors": []}));
        transport.push_json_response(json!({"id": 12, "errors": []}));
        let mut client = SpiceApiClient {
            transport,
            request_id: 11,
        };

        client.handshake().unwrap();
        client.handshake().unwrap();

        assert_eq!(client.request_id, 13);
    }

    #[test]
    fn rejects_response_with_errors() {
        let mut transport = FakeTransport::default();
        transport.push_json_response(json!({"id": 3, "errors": ["bad"]}));
        let mut client = SpiceApiClient {
            transport,
            request_id: 3,
        };

        let err = client.handshake().unwrap_err();
        assert!(matches!(err, SpiceError::Handshake(_)));
        assert!(err.to_string().contains("bad"));
    }

    #[test]
    fn rejects_response_id_mismatch() {
        let mut transport = FakeTransport::default();
        transport.push_json_response(json!({"id": 2, "errors": []}));
        let mut client = SpiceApiClient {
            transport,
            request_id: 1,
        };

        let err = client.handshake().unwrap_err();
        assert!(matches!(err, SpiceError::Handshake(_)));
        assert!(err.to_string().contains("expected 1, got 2"));
    }

    #[test]
    fn rejects_missing_errors_array() {
        let mut transport = FakeTransport::default();
        transport.push_json_response(json!({"id": 5}));
        let mut client = SpiceApiClient {
            transport,
            request_id: 5,
        };

        let err = client.handshake().unwrap_err();
        assert!(matches!(err, SpiceError::Handshake(_)));
        assert!(err.to_string().contains("missing errors array"));
    }

    #[test]
    fn rejects_invalid_json_response() {
        let mut transport = FakeTransport::default();
        transport.responses.push_back(Ok(b"{".to_vec()));
        let mut client = SpiceApiClient {
            transport,
            request_id: 5,
        };

        let err = client.handshake().unwrap_err();
        assert!(matches!(err, SpiceError::Handshake(_)));
        assert!(err.to_string().contains("decode"));
    }

    #[test]
    fn encode_packet_adds_null_terminator_without_password() {
        let packet = encode_packet(br#"{"hello":"world"}"#, &[]);
        assert_eq!(packet.last(), Some(&0));
    }

    #[test]
    fn encode_packet_applies_rc4_when_password_is_present() {
        let plain = br#"{"hello":"world"}"#;
        let encoded = encode_packet(plain, b"secret");
        assert_ne!(&encoded[..plain.len()], plain);
    }

    #[test]
    fn tcp_transport_supports_round_trip_without_password() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 256];
            let read = stream.read(&mut buf).unwrap();
            assert!(buf[..read].ends_with(&[0]));
            stream.write_all(br#"{"id":1,"errors":[]}"#).unwrap();
            stream.write_all(&[0]).unwrap();
        });

        let mut transport =
            TcpSpiceTransport::new(address.ip().to_string(), address.port(), String::new());
        let response = transport.send(br#"{"id":1}"#).unwrap();
        assert_eq!(response, br#"{"id":1,"errors":[]}"#);
        handle.join().unwrap();
    }

    #[test]
    fn tcp_transport_rejects_oversized_response() {
        let mut payload = vec![b'a'; API_RESPONSE_LIMIT + 1];
        payload.push(0);
        let mut reader = Cursor::new(payload);

        let err = super::read_response(&mut reader, &[]).unwrap_err();
        assert!(err.to_string().contains("size limit"));
    }
}
