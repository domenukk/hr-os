//! Typed byte-slice JSON queue parser (`window.__hros_drain_queue`) and string escaper.

use crate::http_and_nav::QueuedHttpReq;

pub(crate) struct JsonByteParser<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> JsonByteParser<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    pub(crate) fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        if self.pos + 4 > self.bytes.len() {
            return None;
        }
        let mut val = 0u16;
        for &b in &self.bytes[self.pos..self.pos + 4] {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return None,
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Some(val)
    }

    fn parse_escape_into(&mut self, out: &mut String) -> Option<()> {
        if self.pos >= self.bytes.len() {
            return None;
        }
        let esc = self.bytes[self.pos];
        self.pos += 1;
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\x08'),
            b'f' => out.push('\x0C'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let first = self.parse_hex4()?;
                if (0xD800..=0xDBFF).contains(&first)
                    && self.pos + 2 <= self.bytes.len()
                    && self.bytes[self.pos] == b'\\'
                    && self.bytes[self.pos + 1] == b'u'
                {
                    let saved = self.pos;
                    self.pos += 2;
                    if let Some(second) = self.parse_hex4() {
                        if (0xDC00..=0xDFFF).contains(&second) {
                            let combined = 0x10000
                                + (((first as u32 - 0xD800) << 10) | (second as u32 - 0xDC00));
                            if let Some(ch) = char::from_u32(combined) {
                                out.push(ch);
                                return Some(());
                            }
                        }
                    }
                    self.pos = saved;
                }
                let decoded_char = match char::from_u32(first as u32) {
                    Some(ch) => ch,
                    None => '\u{FFFD}',
                };
                out.push(decoded_char);
            }
            other => out.push(other as char),
        }
        Some(())
    }

    pub(crate) fn parse_str(&mut self) -> Option<String> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        let mut run_start = self.pos;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'"' => {
                    if self.pos > run_start {
                        let span = match core::str::from_utf8(&self.bytes[run_start..self.pos]) {
                            Ok(s) => s,
                            Err(_utf8_err) => return None,
                        };
                        out.push_str(span);
                    }
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    if self.pos > run_start {
                        let span = match core::str::from_utf8(&self.bytes[run_start..self.pos]) {
                            Ok(s) => s,
                            Err(_utf8_err) => return None,
                        };
                        out.push_str(span);
                    }
                    self.pos += 1;
                    self.parse_escape_into(&mut out)?;
                    run_start = self.pos;
                }
                _ => self.pos += 1,
            }
        }
        None
    }

    pub(crate) fn parse_u64(&mut self) -> Option<u64> {
        self.skip_ws();
        let start = self.pos;
        let mut acc = 0u64;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            acc = acc
                .saturating_mul(10)
                .saturating_add((self.bytes[self.pos] - b'0') as u64);
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        Some(acc)
    }

    pub(crate) fn parse_i32(&mut self) -> Option<i32> {
        let neg = if self.peek()? == b'-' {
            self.pos += 1;
            true
        } else {
            false
        };
        let mag = self.parse_u64()?;
        let clamped = mag.min(i32::MAX as u64) as i32;
        Some(if neg {
            clamped.saturating_neg()
        } else {
            clamped
        })
    }

    pub(crate) fn parse_bool(&mut self) -> Option<bool> {
        match self.peek()? {
            b't' if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Some(true)
            }
            b'f' if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Some(false)
            }
            _ => None,
        }
    }

    pub(crate) fn parse_optional_str(&mut self) -> Option<String> {
        if self.peek()? == b'n' && self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Some(String::new())
        } else {
            self.parse_str()
        }
    }

    fn parse_headers(&mut self) -> Option<Vec<(String, String)>> {
        match self.peek()? {
            b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                return Some(Vec::new());
            }
            b'{' => self.pos += 1,
            _ => return None,
        }
        let mut headers = Vec::new();
        if self.peek()? == b'}' {
            self.pos += 1;
            return Some(headers);
        }
        loop {
            let key = self.parse_str()?;
            if self.peek()? != b':' {
                return None;
            }
            self.pos += 1;
            let val = self.parse_optional_str()?;
            headers.push((key, val));
            match self.peek()? {
                b'}' => {
                    self.pos += 1;
                    return Some(headers);
                }
                b',' => self.pos += 1,
                _ => return None,
            }
        }
    }

    pub(crate) fn skip_value(&mut self) -> Option<()> {
        match self.peek()? {
            b'"' => {
                self.parse_str()?;
                Some(())
            }
            b'{' => {
                self.pos += 1;
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.parse_str()?;
                    if self.peek()? != b':' {
                        return None;
                    }
                    self.pos += 1;
                    self.skip_value()?;
                    match self.peek()? {
                        b'}' => {
                            self.pos += 1;
                            return Some(());
                        }
                        b',' => self.pos += 1,
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.skip_value()?;
                    match self.peek()? {
                        b']' => {
                            self.pos += 1;
                            return Some(());
                        }
                        b',' => self.pos += 1,
                        _ => return None,
                    }
                }
            }
            b't' if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Some(())
            }
            b'f' if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Some(())
            }
            b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Some(())
            }
            b'-' | b'0'..=b'9' => {
                if self.bytes[self.pos] == b'-' {
                    self.pos += 1;
                }
                self.parse_u64()?;
                Some(())
            }
            _ => None,
        }
    }

    fn parse_queued_req(&mut self) -> Option<QueuedHttpReq> {
        if self.peek()? != b'{' {
            return None;
        }
        self.pos += 1;
        let mut req = QueuedHttpReq {
            req_type: String::from("fetch"),
            id: 0,
            url: String::new(),
            method: String::from("GET"),
            headers: Vec::new(),
            body: String::new(),
        };
        if self.peek()? == b'}' {
            self.pos += 1;
            return Some(req);
        }
        loop {
            let key = self.parse_str()?;
            if self.peek()? != b':' {
                return None;
            }
            self.pos += 1;
            match key.as_str() {
                "type" => req.req_type = self.parse_optional_str()?,
                "id" => req.id = self.parse_u64()?,
                "url" => req.url = self.parse_optional_str()?,
                "method" => req.method = self.parse_optional_str()?,
                "headers" => req.headers = self.parse_headers()?,
                "body" => req.body = self.parse_optional_str()?,
                _ => self.skip_value()?,
            }
            match self.peek()? {
                b'}' => {
                    self.pos += 1;
                    return Some(req);
                }
                b',' => self.pos += 1,
                _ => return None,
            }
        }
    }
}

pub(crate) fn parse_queued_http_reqs(raw: &[u8]) -> Option<Vec<QueuedHttpReq>> {
    let mut parser = JsonByteParser::new(raw);
    if parser.peek()? != b'[' {
        return None;
    }
    parser.pos += 1;
    let mut items = Vec::new();
    if parser.peek()? == b']' {
        return Some(items);
    }
    loop {
        items.push(parser.parse_queued_req()?);
        match parser.peek()? {
            b']' => return Some(items),
            b',' => parser.pos += 1,
            _ => return None,
        }
    }
}

pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
