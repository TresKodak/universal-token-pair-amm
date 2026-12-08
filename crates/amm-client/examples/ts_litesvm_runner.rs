use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use amm_client::{LP_ESCROW_ID, SPL_TOKEN_2022_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID, UNIVERSAL_AMM_ID};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_clock::Clock;
use solana_hash::Hash;
use solana_instruction_error::InstructionError;
use solana_message::compiled_instruction::CompiledInstruction;
use solana_message::v0::{self, MessageAddressTableLookup};
use solana_message::{legacy, MessageHeader, VersionedMessage};
use solana_rent::Rent;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction_error::TransactionError;

// ── Minimal Pure-Std JSON Parser & Writer ────────────────────────────────────

#[allow(dead_code)]
#[derive(Clone, Debug)]
enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> Result<&BTreeMap<String, Json>, String> {
        match self {
            Json::Obj(m) => Ok(m),
            _ => Err("expected JSON object".to_string()),
        }
    }

    fn get(&self, k: &str) -> Option<&Json> {
        self.as_obj().ok()?.get(k)
    }

    fn req_str(&self, k: &str) -> Result<&str, String> {
        match self.get(k) {
            Some(Json::Str(s)) => Ok(s.as_str()),
            _ => Err(format!("missing string field '{k}'")),
        }
    }

    fn opt_str(&self, k: &str) -> Result<Option<&str>, String> {
        match self.get(k) {
            None | Some(Json::Null) => Ok(None),
            Some(Json::Str(s)) => Ok(Some(s.as_str())),
            _ => Err(format!("field '{k}' must be string or null")),
        }
    }

    fn req_i64(&self, k: &str) -> Result<i64, String> {
        match self.get(k) {
            Some(Json::Int(n)) => Ok(*n),
            Some(Json::Str(s)) => s
                .parse::<i64>()
                .map_err(|e| format!("invalid integer in '{k}': {e}")),
            _ => Err(format!("missing integer field '{k}'")),
        }
    }

    fn opt_i64(&self, k: &str) -> Result<Option<i64>, String> {
        match self.get(k) {
            None | Some(Json::Null) => Ok(None),
            Some(Json::Int(n)) => Ok(Some(*n)),
            Some(Json::Str(s)) => s
                .parse::<i64>()
                .map(Some)
                .map_err(|e| format!("invalid integer in '{k}': {e}")),
            _ => Err(format!("field '{k}' must be integer or null")),
        }
    }

    fn req_u64(&self, k: &str) -> Result<u64, String> {
        let v = self.req_i64(k)?;
        u64::try_from(v).map_err(|_| format!("negative u64 in '{k}': {v}"))
    }

    fn opt_u64(&self, k: &str) -> Result<Option<u64>, String> {
        match self.opt_i64(k)? {
            None => Ok(None),
            Some(v) => u64::try_from(v)
                .map(Some)
                .map_err(|_| format!("negative u64 in '{k}': {v}")),
        }
    }

    fn opt_bool(&self, k: &str) -> Result<Option<bool>, String> {
        match self.get(k) {
            None | Some(Json::Null) => Ok(None),
            Some(Json::Bool(b)) => Ok(Some(*b)),
            _ => Err(format!("field '{k}' must be bool or null")),
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            b: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.b.len() && self.b[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.b.get(self.pos).copied()
    }

    fn expect(&mut self, ch: u8) -> Result<(), String> {
        self.skip_ws();
        if self.b.get(self.pos).copied() == Some(ch) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at {}", ch as char, self.pos))
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            self.pos += 1;
            if c == b'"' {
                return Ok(out);
            }
            if c == b'\\' {
                let esc = *self
                    .b
                    .get(self.pos)
                    .ok_or_else(|| "EOF in escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.b.len() {
                            return Err("short \\u".to_string());
                        }
                        let hex = std::str::from_utf8(&self.b[self.pos..self.pos + 4])
                            .map_err(|e| e.to_string())?;
                        let cp = u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                        out.push(char::from_u32(cp).ok_or_else(|| "bad unicode".to_string())?);
                        self.pos += 4;
                    }
                    _ => return Err(format!("bad escape \\{}", esc as char)),
                }
            } else {
                let start = self.pos - 1;
                while self.pos < self.b.len()
                    && self.b[self.pos] >= 0x80
                    && (self.b[self.pos] & 0xC0) == 0x80
                {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.pos]).map_err(|e| e.to_string())?;
                out.push_str(s);
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_val(&mut self) -> Result<Json, String> {
        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                let mut m = BTreeMap::new();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Json::Obj(m));
                }
                loop {
                    let k = self.parse_str()?;
                    self.expect(b':')?;
                    let v = self.parse_val()?;
                    m.insert(k, v);
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            break;
                        }
                        other => return Err(format!("unexpected {other:?} in object")),
                    }
                }
                Ok(Json::Obj(m))
            }
            Some(b'[') => {
                self.pos += 1;
                let mut arr = Vec::new();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Json::Arr(arr));
                }
                loop {
                    arr.push(self.parse_val()?);
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        other => return Err(format!("unexpected {other:?} in array")),
                    }
                }
                Ok(Json::Arr(arr))
            }
            Some(b'"') => Ok(Json::Str(self.parse_str()?)),
            Some(b't') if self.b[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(Json::Bool(true))
            }
            Some(b'f') if self.b[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(Json::Bool(false))
            }
            Some(b'n') if self.b[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(Json::Null)
            }
            Some(c) if c == b'-' || c.is_ascii_digit() => {
                let start = self.pos;
                if c == b'-' {
                    self.pos += 1;
                }
                while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.pos]).map_err(|e| e.to_string())?;
                Ok(Json::Int(s.parse::<i64>().map_err(|e| e.to_string())?))
            }
            other => Err(format!("unexpected token {other:?} at {}", self.pos)),
        }
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_str_arr(items: &[String]) -> String {
    let mut out = String::from("[");
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_str(s));
    }
    out.push(']');
    out
}

// ── Minimal Pure-Std Base64 Encoder & Decoder ────────────────────────────────

const B64_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHA[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHA[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_ALPHA[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ALPHA[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn b64_val(c: u8) -> Result<u8, String> {
    match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'a'..=b'z' => Ok(c - b'a' + 26),
        b'0'..=b'9' => Ok(c - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(format!("invalid base64 byte {c}")),
    }
}

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return Err("base64 length must be multiple of 4".to_string());
    }
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        let c_pad = chunk[2] == b'=';
        let d_pad = chunk[3] == b'=';
        let c = if c_pad { 0 } else { b64_val(chunk[2])? };
        let d = if d_pad { 0 } else { b64_val(chunk[3])? };
        out.push((a << 2) | (b >> 4));
        if !c_pad {
            out.push((b << 4) | (c >> 2));
        }
        if !d_pad {
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

// ── Minimal Solana Wire VersionedTransaction Decoder ─────────────────────────

struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn read_u8(&mut self) -> Result<u8, String> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| "unexpected EOF in wire tx".to_string())?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        if self.pos + len > self.data.len() {
            return Err("unexpected EOF reading wire slice".to_string());
        }
        let s = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    fn read_compact_u16(&mut self) -> Result<usize, String> {
        let mut val: usize = 0;
        let mut shift: usize = 0;
        for _ in 0..3 {
            let elem = usize::from(self.read_u8()?);
            val |= (elem & 0x7f) << shift;
            if (elem & 0x80) == 0 {
                return Ok(val);
            }
            shift += 7;
        }
        Err("malformed compact-u16".to_string())
    }

    fn read_address(&mut self) -> Result<Address, String> {
        let bytes: [u8; 32] = self.read_bytes(32)?.try_into().unwrap();
        Ok(Address::new_from_array(bytes))
    }

    fn read_header(&mut self) -> Result<MessageHeader, String> {
        Ok(MessageHeader {
            num_required_signatures: self.read_u8()?,
            num_readonly_signed_accounts: self.read_u8()?,
            num_readonly_unsigned_accounts: self.read_u8()?,
        })
    }

    fn read_compiled_ixs(&mut self) -> Result<Vec<CompiledInstruction>, String> {
        let count = self.read_compact_u16()?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let program_id_index = self.read_u8()?;
            let acc_len = self.read_compact_u16()?;
            let accounts = self.read_bytes(acc_len)?.to_vec();
            let data_len = self.read_compact_u16()?;
            let data = self.read_bytes(data_len)?.to_vec();
            out.push(CompiledInstruction {
                program_id_index,
                accounts,
                data,
            });
        }
        Ok(out)
    }
}

fn decode_wire_versioned_tx(bytes: &[u8]) -> Result<VersionedTransaction, String> {
    let mut r = WireReader {
        data: bytes,
        pos: 0,
    };
    let sig_count = r.read_compact_u16()?;
    let mut sig_arrays = Vec::with_capacity(sig_count);
    for _ in 0..sig_count {
        let arr: [u8; 64] = r.read_bytes(64)?.try_into().unwrap();
        sig_arrays.push(arr);
    }

    let first_msg_byte = *r
        .data
        .get(r.pos)
        .ok_or_else(|| "missing message bytes".to_string())?;

    let message = if (first_msg_byte & 0x80) == 0 {
        let header = r.read_header()?;
        let keys_len = r.read_compact_u16()?;
        let mut account_keys = Vec::with_capacity(keys_len);
        for _ in 0..keys_len {
            account_keys.push(r.read_address()?);
        }
        let bh_bytes: [u8; 32] = r.read_bytes(32)?.try_into().unwrap();
        let recent_blockhash = Hash::new_from_array(bh_bytes);
        let instructions = r.read_compiled_ixs()?;
        VersionedMessage::Legacy(legacy::Message {
            header,
            account_keys,
            recent_blockhash,
            instructions,
        })
    } else {
        let version = r.read_u8()? & 0x7f;
        if version != 0 {
            return Err(format!(
                "unsupported versioned tx message version {version}"
            ));
        }
        let header = r.read_header()?;
        let keys_len = r.read_compact_u16()?;
        let mut account_keys = Vec::with_capacity(keys_len);
        for _ in 0..keys_len {
            account_keys.push(r.read_address()?);
        }
        let bh_bytes: [u8; 32] = r.read_bytes(32)?.try_into().unwrap();
        let recent_blockhash = Hash::new_from_array(bh_bytes);
        let instructions = r.read_compiled_ixs()?;
        let alt_count = r.read_compact_u16()?;
        let mut address_table_lookups = Vec::with_capacity(alt_count);
        for _ in 0..alt_count {
            let account_key = r.read_address()?;
            let w_len = r.read_compact_u16()?;
            let writable_indexes = r.read_bytes(w_len)?.to_vec();
            let r_len = r.read_compact_u16()?;
            let readonly_indexes = r.read_bytes(r_len)?.to_vec();
            address_table_lookups.push(MessageAddressTableLookup {
                account_key,
                writable_indexes,
                readonly_indexes,
            });
        }
        VersionedMessage::V0(v0::Message {
            header,
            account_keys,
            recent_blockhash,
            instructions,
            address_table_lookups,
        })
    };

    if r.pos != bytes.len() {
        return Err(format!(
            "trailing {} bytes after wire transaction",
            bytes.len() - r.pos
        ));
    }

    let signatures = sig_arrays.into_iter().map(Into::into).collect();
    Ok(VersionedTransaction {
        signatures,
        message,
    })
}

fn extract_custom_error(err: &TransactionError) -> Option<u32> {
    if let TransactionError::InstructionError(_, InstructionError::Custom(code)) = err {
        Some(*code)
    } else {
        None
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/amm-client is two levels below workspace root")
        .to_path_buf()
}

fn load_default_programs(svm: &mut LiteSVM) -> Result<(), String> {
    let deploy_dir = env::var("SBF_OUT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| workspace_root().join("target").join("deploy"));
    for (id, file) in [
        (UNIVERSAL_AMM_ID, "universal_amm.so"),
        (LP_ESCROW_ID, "lp_escrow.so"),
    ] {
        let p = deploy_dir.join(file);
        let bytes = fs::read(&p).map_err(|e| {
            format!(
                "Failed to read SBF program {} (run cargo-build-sbf first): {e}",
                p.display()
            )
        })?;
        svm.add_program(id, &bytes)
            .map_err(|e| format!("LiteSVM add_program({file}) failed: {e:?}"))?;
    }
    Ok(())
}

fn parse_addr(s: &str) -> Result<Address, String> {
    Address::from_str(s).map_err(|e| format!("invalid address '{s}': {e}"))
}

fn handle_command(svm: &mut LiteSVM, req: &Json) -> Result<String, String> {
    let op = req.req_str("op")?;
    match op {
        "ping" => Ok(r#"{"ok":true}"#.to_string()),
        "load_program" => {
            let program_id = parse_addr(req.req_str("program_id")?)?;
            let path = req.req_str("so_path")?;
            let bytes = fs::read(path).map_err(|e| format!("read '{path}': {e}"))?;
            svm.add_program(program_id, &bytes)
                .map_err(|e| format!("add_program failed: {e:?}"))?;
            Ok(r#"{"ok":true}"#.to_string())
        }
        "get_latest_blockhash" => {
            if req.opt_bool("expire")?.unwrap_or(false) {
                svm.expire_blockhash();
            }
            let bh = svm.latest_blockhash();
            Ok(format!(
                r#"{{"ok":true,"blockhash":{}}}"#,
                json_str(&bh.to_string())
            ))
        }
        "expire_blockhash" => {
            svm.expire_blockhash();
            let bh = svm.latest_blockhash();
            Ok(format!(
                r#"{{"ok":true,"blockhash":{}}}"#,
                json_str(&bh.to_string())
            ))
        }
        "min_rent" => {
            let space = usize::try_from(req.req_u64("space")?).map_err(|e| e.to_string())?;
            let lamports = svm.get_sysvar::<Rent>().minimum_balance(space);
            Ok(format!(r#"{{"ok":true,"lamports":{lamports}}}"#))
        }
        "airdrop" => {
            let pubkey = parse_addr(req.req_str("pubkey")?)?;
            let lamports = req.req_u64("lamports")?;
            svm.airdrop(&pubkey, lamports)
                .map_err(|e| format!("airdrop failed: {e:?}"))?;
            let bal = svm.get_balance(&pubkey).unwrap_or(0);
            Ok(format!(r#"{{"ok":true,"lamports":{bal}}}"#))
        }
        "set_account" => {
            let pubkey = parse_addr(req.req_str("pubkey")?)?;
            let lamports = req.req_u64("lamports")?;
            let owner = parse_addr(req.req_str("owner")?)?;
            let data = b64_decode(req.req_str("data_base64")?)?;
            let executable = req.opt_bool("executable")?.unwrap_or(false);
            svm.set_account(
                pubkey,
                Account {
                    lamports,
                    data,
                    owner,
                    executable,
                    rent_epoch: 0,
                },
            )
            .map_err(|e| format!("set_account failed: {e:?}"))?;
            Ok(r#"{"ok":true}"#.to_string())
        }
        "create_mint" => {
            let mint = parse_addr(req.req_str("mint")?)?;
            let token_prog = match req.opt_str("token_program")? {
                Some(s) => parse_addr(s)?,
                None => SPL_TOKEN_PROGRAM_ID,
            };
            let decimals = u8::try_from(req.req_u64("decimals")?)
                .map_err(|_| "decimals out of u8 range".to_string())?;
            let auth = parse_addr(req.req_str("mint_authority")?)?;
            let fee_bps = req.opt_u64("transfer_fee_bps")?;
            let max_fee = req.opt_u64("maximum_fee")?.unwrap_or(0);

            let mut data = if fee_bps.is_some() {
                if token_prog != SPL_TOKEN_2022_PROGRAM_ID {
                    return Err("transfer_fee_bps requires Token-2022 program".to_string());
                }
                vec![0u8; 278]
            } else {
                vec![0u8; 82]
            };
            data[0..4].copy_from_slice(&1u32.to_le_bytes());
            data[4..36].copy_from_slice(auth.as_ref());
            data[44] = decimals;
            data[45] = 1;
            if let Some(bps) = fee_bps {
                let bps_u16 = u16::try_from(bps).map_err(|_| "bps > u16::MAX".to_string())?;
                data[165] = 1; // AccountType::Mint
                data[166..168].copy_from_slice(&1u16.to_le_bytes()); // TransferFeeConfig
                data[168..170].copy_from_slice(&108u16.to_le_bytes());
                let tlv = &mut data[170..278];
                tlv[0..32].copy_from_slice(auth.as_ref());
                tlv[32..64].copy_from_slice(auth.as_ref());
                tlv[72..80].copy_from_slice(&max_fee.to_le_bytes());
                tlv[80..82].copy_from_slice(&bps_u16.to_le_bytes());
                tlv[90..98].copy_from_slice(&max_fee.to_le_bytes());
                tlv[98..100].copy_from_slice(&bps_u16.to_le_bytes());
            }
            let lamports = svm.get_sysvar::<Rent>().minimum_balance(data.len());
            svm.set_account(
                mint,
                Account {
                    lamports,
                    data,
                    owner: token_prog,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .map_err(|e| format!("create_mint failed: {e:?}"))?;
            Ok(r#"{"ok":true}"#.to_string())
        }
        "create_token_account" => {
            let pubkey = parse_addr(req.req_str("pubkey")?)?;
            let mint = parse_addr(req.req_str("mint")?)?;
            let owner = parse_addr(req.req_str("owner")?)?;
            let token_prog = match req.opt_str("token_program")? {
                Some(s) => parse_addr(s)?,
                None => SPL_TOKEN_PROGRAM_ID,
            };
            let amount = req.opt_u64("amount")?.unwrap_or(0);
            let mut data = vec![0u8; 165];
            data[0..32].copy_from_slice(mint.as_ref());
            data[32..64].copy_from_slice(owner.as_ref());
            data[64..72].copy_from_slice(&amount.to_le_bytes());
            data[108] = 1;
            let lamports = svm.get_sysvar::<Rent>().minimum_balance(data.len());
            svm.set_account(
                pubkey,
                Account {
                    lamports,
                    data,
                    owner: token_prog,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .map_err(|e| format!("create_token_account failed: {e:?}"))?;
            Ok(r#"{"ok":true}"#.to_string())
        }
        "send_tx" => {
            let raw = b64_decode(req.req_str("tx_base64")?)?;
            let tx = decode_wire_versioned_tx(&raw)?;
            if req.opt_bool("expire_before")?.unwrap_or(false) {
                svm.expire_blockhash();
            }
            match svm.send_transaction(tx) {
                Ok(meta) => {
                    let bh = svm.latest_blockhash().to_string();
                    Ok(format!(
                        r#"{{"ok":true,"compute_units":{},"logs":{},"latest_blockhash":{}}}"#,
                        meta.compute_units_consumed,
                        json_str_arr(&meta.logs),
                        json_str(&bh)
                    ))
                }
                Err(failed) => {
                    let custom = extract_custom_error(&failed.err)
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "null".to_string());
                    let err_str = format!("{:?}", failed.err);
                    Ok(format!(
                        r#"{{"ok":false,"error":{},"custom_error_code":{},"compute_units":{},"logs":{}}}"#,
                        json_str(&err_str),
                        custom,
                        failed.meta.compute_units_consumed,
                        json_str_arr(&failed.meta.logs)
                    ))
                }
            }
        }
        "advance_clock" => {
            let mut clock = svm.get_sysvar::<Clock>();
            if let Some(ts) = req.opt_i64("unix_timestamp")? {
                clock.unix_timestamp = ts;
            }
            if let Some(dt) = req.opt_i64("delta_seconds")? {
                clock.unix_timestamp = clock.unix_timestamp.saturating_add(dt);
            }
            if let Some(ep) = req.opt_u64("epoch")? {
                clock.epoch = ep;
            }
            let target_slot = if let Some(s) = req.opt_u64("slot")? {
                Some(s)
            } else {
                req.opt_u64("delta_slots")?
                    .map(|ds| clock.slot.saturating_add(ds))
            };
            if let Some(slot) = target_slot {
                svm.warp_to_slot(slot);
                clock.slot = slot;
            }
            svm.set_sysvar::<Clock>(&clock);
            let bh = svm.latest_blockhash().to_string();
            Ok(format!(
                r#"{{"ok":true,"unix_timestamp":{},"slot":{},"epoch":{},"latest_blockhash":{}}}"#,
                clock.unix_timestamp,
                clock.slot,
                clock.epoch,
                json_str(&bh)
            ))
        }
        "get_account" => {
            let pubkey = parse_addr(req.req_str("pubkey")?)?;
            match svm.get_account(&pubkey) {
                None => Ok(r#"{"ok":true,"exists":false}"#.to_string()),
                Some(acc) => Ok(format!(
                    r#"{{"ok":true,"exists":true,"lamports":{},"owner":{},"executable":{},"data_base64":{}}}"#,
                    acc.lamports,
                    json_str(&acc.owner.to_string()),
                    acc.executable,
                    json_str(&b64_encode(&acc.data))
                )),
            }
        }
        "get_token_account" => {
            let pubkey = parse_addr(req.req_str("pubkey")?)?;
            match svm.get_account(&pubkey) {
                None => Ok(r#"{"ok":true,"exists":false}"#.to_string()),
                Some(acc) => {
                    if acc.data.len() < 165 {
                        return Err(format!(
                            "account {pubkey} shorter than 165B ({})",
                            acc.data.len()
                        ));
                    }
                    let mint = Address::new_from_array(acc.data[0..32].try_into().unwrap());
                    let owner = Address::new_from_array(acc.data[32..64].try_into().unwrap());
                    let amount = u64::from_le_bytes(acc.data[64..72].try_into().unwrap());
                    let del_tag = u32::from_le_bytes(acc.data[72..76].try_into().unwrap());
                    let delegate_json = if del_tag == 1 {
                        let d = Address::new_from_array(acc.data[76..108].try_into().unwrap());
                        json_str(&d.to_string())
                    } else {
                        "null".to_string()
                    };
                    let state = acc.data[108];
                    let delegated_amount =
                        u64::from_le_bytes(acc.data[121..129].try_into().unwrap());
                    Ok(format!(
                        r#"{{"ok":true,"exists":true,"owner_program":{},"mint":{},"owner":{},"amount":"{}","delegate":{},"delegated_amount":"{}","state":{},"data_base64":{}}}"#,
                        json_str(&acc.owner.to_string()),
                        json_str(&mint.to_string()),
                        json_str(&owner.to_string()),
                        amount,
                        delegate_json,
                        delegated_amount,
                        state,
                        json_str(&b64_encode(&acc.data))
                    ))
                }
            }
        }
        other => Err(format!("unknown op '{other}'")),
    }
}

fn main() {
    let mut svm = LiteSVM::new();
    if let Err(err) = load_default_programs(&mut svm) {
        let out = format!(r#"{{"ok":false,"error":{}}}"#, json_str(&err));
        println!("{out}");
        std::process::exit(1);
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out_lock = stdout.lock();

    for line in stdin.lock().lines() {
        let raw = match line {
            Ok(l) => l,
            Err(e) => {
                let _ = writeln!(
                    out_lock,
                    r#"{{"ok":false,"error":{}}}"#,
                    json_str(&format!("stdin read error: {e}"))
                );
                let _ = out_lock.flush();
                break;
            }
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match Parser::new(trimmed).parse_val() {
            Ok(req) => match handle_command(&mut svm, &req) {
                Ok(ok_json) => ok_json,
                Err(err) => format!(r#"{{"ok":false,"error":{}}}"#, json_str(&err)),
            },
            Err(err) => format!(r#"{{"ok":false,"error":{}}}"#, json_str(&err)),
        };
        let _ = writeln!(out_lock, "{resp}");
        let _ = out_lock.flush();
    }
}
