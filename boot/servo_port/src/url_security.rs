//! SEC-02 / C-05: Zero-Differential URL & Proxy Canonicalization for `/api/{kernel,telemetry,status,apps}` Guards.

const MAX_JSONP_UNWRAP_DEPTH: usize = 4;
const MAX_PERCENT_DECODE_PASSES: usize = 16;

fn has_ascii_control_byte(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b <= 0x1F || b == 0x7F)
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn find_ignore_ascii_case(haystack: &str, needle: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || hb.len() < nb.len() {
        return None;
    }
    (0..=hb.len() - nb.len()).find(|&i| hb[i..i + nb.len()].eq_ignore_ascii_case(nb))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(bytes: &[u8], plus_as_space: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn is_allowed_query_ws_byte(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r')
}

fn has_forbidden_query_value_byte(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| (b <= 0x1F || b == 0x7F) && !is_allowed_query_ws_byte(b))
}

fn percent_decode_convergent(input: &[u8]) -> Option<Vec<u8>> {
    if has_ascii_control_byte(input) {
        return None;
    }
    let mut cur = input.to_vec();
    for _ in 0..MAX_PERCENT_DECODE_PASSES {
        let next = percent_decode_once(&cur, false);
        if has_ascii_control_byte(&next) {
            return None;
        }
        if next == cur {
            return Some(cur);
        }
        cur = next;
    }
    None
}

fn percent_decode_query_value_convergent(input: &[u8]) -> Option<Vec<u8>> {
    if has_ascii_control_byte(input) {
        return None;
    }
    let mut cur = percent_decode_once(input, true);
    if has_forbidden_query_value_byte(&cur) {
        return None;
    }
    for _ in 0..MAX_PERCENT_DECODE_PASSES {
        let next = percent_decode_once(&cur, false);
        if has_forbidden_query_value_byte(&next) {
            return None;
        }
        if next == cur {
            return Some(cur);
        }
        cur = next;
    }
    None
}

fn decode_query_value_preserving_ws_once(raw_v: &str) -> Option<String> {
    let bytes = raw_v.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                let dec = (hi << 4) | lo;
                match dec {
                    b'\t' => out.extend_from_slice(b"%09"),
                    b'\n' => out.extend_from_slice(b"%0A"),
                    b'\r' => out.extend_from_slice(b"%0D"),
                    b if b <= 0x1F || b == 0x7F => return None,
                    b => out.push(b),
                }
                i += 3;
                continue;
            }
        }
        if bytes[i] <= 0x1F || bytes[i] == 0x7F {
            return None;
        }
        out.push(bytes[i]);
        i += 1;
    }
    let s = match String::from_utf8(out) {
        Ok(s) => s,
        Err(_utf8_err) => return None,
    };
    Some(s)
}

#[inline]
fn utf8_str_opt(bytes: &[u8]) -> Option<&str> {
    let s = match core::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_utf8_err) => return None,
    };
    Some(s)
}

fn decode_query_and_frag_preserving_ws_once(after_q: &str) -> Option<String> {
    let (query_part, frag_opt) = match after_q.split_once('#') {
        Some((q, f)) => (q, Some(f)),
        None => (after_q, None),
    };
    let mut out = String::with_capacity(after_q.len());
    let mut start = 0usize;
    let qb = query_part.as_bytes();
    for idx in 0..=qb.len() {
        if idx == qb.len() || qb[idx] == b'&' || qb[idx] == b';' {
            let pair = &query_part[start..idx];
            if !pair.is_empty() {
                if let Some((raw_k, raw_v)) = pair.split_once('=') {
                    let dec_k = percent_decode_once(raw_k.as_bytes(), false);
                    if has_ascii_control_byte(&dec_k) {
                        return None;
                    }
                    out.push_str(utf8_str_opt(&dec_k)?);
                    out.push('=');
                    out.push_str(&decode_query_value_preserving_ws_once(raw_v)?);
                } else {
                    let dec_k = percent_decode_once(pair.as_bytes(), false);
                    if has_ascii_control_byte(&dec_k) {
                        return None;
                    }
                    out.push_str(utf8_str_opt(&dec_k)?);
                }
            }
            if idx < qb.len() {
                out.push(qb[idx] as char);
            }
            start = idx + 1;
        }
    }
    if let Some(frag) = frag_opt {
        let dec_f = percent_decode_once(frag.as_bytes(), false);
        if has_ascii_control_byte(&dec_f) {
            return None;
        }
        out.push('#');
        out.push_str(utf8_str_opt(&dec_f)?);
    }
    Some(out)
}

fn percent_decode_url_preserving_query_ws(input: &str) -> Option<String> {
    if has_ascii_control_byte(input.as_bytes()) {
        return None;
    }
    let mut cur = input.to_string();
    for _ in 0..MAX_PERCENT_DECODE_PASSES {
        let frag_pos = match cur.find('#') {
            Some(pos) => pos,
            None => cur.len(),
        };
        let next = match cur[..frag_pos].find('?') {
            None => {
                let next_bytes = percent_decode_once(cur.as_bytes(), false);
                if has_ascii_control_byte(&next_bytes) {
                    return None;
                }
                match String::from_utf8(next_bytes) {
                    Ok(s) => s,
                    Err(_utf8_err) => return None,
                }
            }
            Some(qi) => {
                let p_bytes = percent_decode_once(&cur.as_bytes()[..qi], false);
                if has_ascii_control_byte(&p_bytes) {
                    return None;
                }
                let p_str = utf8_str_opt(&p_bytes)?;
                let q_str = decode_query_and_frag_preserving_ws_once(&cur[qi + 1..])?;
                format!("{p_str}?{q_str}")
            }
        };
        if next == cur {
            return Some(cur);
        }
        cur = next;
    }
    None
}

fn is_valid_url_query(query: &str) -> bool {
    if has_ascii_control_byte(query.as_bytes()) {
        return false;
    }
    for pair in query.split(['&', ';']) {
        if pair.is_empty() {
            continue;
        }
        match pair.split_once('=') {
            Some((raw_k, raw_v)) => {
                let key_once = percent_decode_once(raw_k.as_bytes(), true);
                if percent_decode_convergent(&key_once).is_none()
                    || percent_decode_query_value_convergent(raw_v.as_bytes()).is_none()
                {
                    return false;
                }
            }
            None => {
                let key_once = percent_decode_once(pair.as_bytes(), true);
                if percent_decode_convergent(&key_once).is_none() {
                    return false;
                }
            }
        }
    }
    true
}

fn lookup_named_html_entity(name: &str) -> Option<Option<char>> {
    let lower = name.to_ascii_lowercase();
    let ch = match lower.as_str() {
        "tab" | "newline" => return Some(None),
        "amp" => '&',
        "colon" => ':',
        "sol" => '/',
        "bsol" => '\\',
        "quest" => '?',
        "num" => '#',
        "equals" => '=',
        "semi" => ';',
        "percnt" => '%',
        "period" => '.',
        "commat" => '@',
        "plus" => '+',
        "lowbar" | "underbar" => '_',
        "hyphen" | "dash" => '-',
        "lsqb" | "lbrack" => '[',
        "rsqb" | "rbrack" => ']',
        "excl" => '!',
        "dollar" => '$',
        "apos" => '\'',
        "quot" => '"',
        "lt" => '<',
        "gt" => '>',
        "lpar" => '(',
        "rpar" => ')',
        "ast" | "midast" => '*',
        "comma" => ',',
        "hat" => '^',
        "grave" | "diacriticalgrave" => '`',
        "lcub" | "lbrace" => '{',
        "verbar" | "vert" | "verticalline" => '|',
        "rcub" | "rbrace" => '}',
        _ => return None,
    };
    Some(Some(ch))
}

fn unescape_numeric_entity(rest: &[u8]) -> Result<Option<(char, usize)>, ()> {
    if rest.is_empty() || rest[0] != b'#' {
        return Ok(None);
    }
    let (is_hex, start) = if rest.len() > 1 && matches!(rest[1], b'x' | b'X') {
        (true, 2usize)
    } else {
        (false, 1usize)
    };
    let mut idx = start;
    let mut code: u32 = 0;
    let mut digits = 0usize;
    while idx < rest.len() && digits < 8 {
        let digit = if is_hex {
            hex_nibble(rest[idx]).map(u32::from)
        } else if rest[idx].is_ascii_digit() {
            Some((rest[idx] - b'0') as u32)
        } else {
            None
        };
        let Some(d) = digit else {
            break;
        };
        code = code
            .saturating_mul(if is_hex { 16 } else { 10 })
            .saturating_add(d);
        idx += 1;
        digits += 1;
    }
    if digits == 0 {
        return Ok(None);
    }
    if idx < rest.len() && rest[idx] == b';' {
        idx += 1;
    }
    if code <= 0x1F || code == 0x7F || code > 0x10FFFF || (0xD800..=0xDFFF).contains(&code) {
        return Err(());
    }
    let ch = char::from_u32(code).ok_or(())?;
    Ok(Some((ch, idx)))
}

fn unescape_html_entities(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    if has_ascii_control_byte(bytes) {
        return None;
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' && i + 1 < bytes.len() {
            let rest = &bytes[i + 1..];
            let num_ent = match unescape_numeric_entity(rest) {
                Ok(parsed) => parsed,
                Err(_bad_ent) => return None,
            };
            if let Some((ch, consumed)) = num_ent {
                out.push(ch);
                i += 1 + consumed;
                continue;
            }
            let mut end = 0usize;
            while end < rest.len() && end < 24 && rest[end].is_ascii_alphanumeric() {
                end += 1;
            }
            if end > 0 {
                let name = &input[i + 1..i + 1 + end];
                let has_semi = end < rest.len() && rest[end] == b';';
                let allow_bare = matches!(
                    name.to_ascii_lowercase().as_str(),
                    "amp" | "lt" | "gt" | "quot"
                ) && (end == rest.len() || rest[end] != b'=');
                if has_semi || allow_bare {
                    if let Some(mapped) = lookup_named_html_entity(name) {
                        let ch = mapped?;
                        out.push(ch);
                        i += 1 + end + usize::from(has_semi);
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    if has_ascii_control_byte(out.as_bytes()) {
        return None;
    }
    Some(out)
}

fn is_valid_port_digits(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.len() <= 5
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str
            .parse::<u32>()
            .is_ok_and(|p| (1..=65535).contains(&p))
}

fn split_and_validate_host_port(auth: &str) -> Option<&str> {
    if auth.is_empty() || auth.contains('@') {
        return None;
    }
    if auth.starts_with('[') {
        let close = auth.find(']')?;
        let host = &auth[..=close];
        let after = &auth[close + 1..];
        if after.is_empty() {
            return Some(host);
        }
        let port_str = after.strip_prefix(':')?;
        return is_valid_port_digits(port_str).then_some(host);
    }
    match auth.split_once(':') {
        Some((host, port_str)) => {
            if host.is_empty()
                || host.contains('[')
                || host.contains(']')
                || !is_valid_port_digits(port_str)
            {
                None
            } else {
                Some(host)
            }
        }
        None => (!auth.contains('[') && !auth.contains(']')).then_some(auth),
    }
}

fn validate_authority_host(raw_auth: &str) -> Option<String> {
    if raw_auth.is_empty() || raw_auth.contains('\\') || has_ascii_control_byte(raw_auth.as_bytes())
    {
        return None;
    }
    split_and_validate_host_port(raw_auth)?;
    let dec_bytes = percent_decode_convergent(raw_auth.as_bytes())?;
    let dec_auth = utf8_str_opt(&dec_bytes)?;
    if dec_auth
        .bytes()
        .any(|b| b <= b' ' || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#'))
    {
        return None;
    }
    let host = split_and_validate_host_port(dec_auth)?;
    Some(host.to_ascii_lowercase())
}

struct SplitUrlParts<'a> {
    scheme: Option<&'a str>,
    authority: Option<&'a str>,
    raw_path: &'a str,
    raw_query: Option<&'a str>,
    entity_raw_query: Option<&'a str>,
}

enum UrlParseOutcome<'a> {
    Empty,
    Malformed,
    Valid(SplitUrlParts<'a>),
}

fn strip_url_fragment(remainder: &str) -> &str {
    match remainder.split_once('#') {
        Some((before_hash, _frag)) => before_hash,
        None => remainder,
    }
}

fn strip_non_entity_fragment(remainder: &str) -> &str {
    let bytes = remainder.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1] != b'&') {
            return &remainder[..i];
        }
    }
    remainder
}

fn split_path_and_query(remainder: &str) -> (&str, Option<&str>, Option<&str>) {
    let before_frag = strip_url_fragment(remainder);
    let (raw_path, raw_query) = match before_frag.split_once('?') {
        Some((p, q)) => (if p.is_empty() { "/" } else { p }, Some(q)),
        None => (
            if before_frag.is_empty() {
                "/"
            } else {
                before_frag
            },
            None,
        ),
    };
    let before_non_ent = strip_non_entity_fragment(remainder);
    let entity_raw_query = if before_non_ent.len() > before_frag.len() {
        before_non_ent
            .split_once('?')
            .map(|(_, q)| q)
            .filter(|&q| Some(q) != raw_query)
    } else {
        None
    };
    (raw_path, raw_query, entity_raw_query)
}

fn is_valid_scheme_prefix(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn finalize_url_parts(parts: SplitUrlParts<'_>) -> UrlParseOutcome<'_> {
    if parts.raw_query.is_some_and(|q| !is_valid_url_query(q))
        || parts
            .entity_raw_query
            .is_some_and(|q| !is_valid_url_query(q))
    {
        UrlParseOutcome::Malformed
    } else {
        UrlParseOutcome::Valid(parts)
    }
}

fn parse_schemed_url_structure<'a>(
    cand_scheme: &'a str,
    after_colon: &'a str,
) -> UrlParseOutcome<'a> {
    let ab = after_colon.as_bytes();
    if cand_scheme.eq_ignore_ascii_case("http") || cand_scheme.eq_ignore_ascii_case("https") {
        if ab.len() < 2 || ab[0] != b'/' || ab[1] != b'/' {
            return UrlParseOutcome::Malformed;
        }
        let stripped = &after_colon[2..];
        let auth_end = match stripped.find(['/', '?', '#']) {
            Some(pos) => pos,
            None => stripped.len(),
        };
        let authority = &stripped[..auth_end];
        if validate_authority_host(authority).is_none() {
            return UrlParseOutcome::Malformed;
        }
        let (raw_path, raw_query, entity_raw_query) = split_path_and_query(&stripped[auth_end..]);
        return finalize_url_parts(SplitUrlParts {
            scheme: Some(cand_scheme),
            authority: Some(authority),
            raw_path,
            raw_query,
            entity_raw_query,
        });
    }
    if ab.first() == Some(&b'\\') || (ab.len() >= 2 && ab[0] == b'/' && ab[1] == b'\\') {
        return UrlParseOutcome::Malformed;
    }
    let rest = if ab.len() >= 2 && ab[0] == b'/' && ab[1] == b'/' {
        let after_slashes = &after_colon[2..];
        let path_off = match after_slashes.find(['/', '?', '#']) {
            Some(pos) => pos,
            None => after_slashes.len(),
        };
        if after_slashes[..path_off].contains('\\') {
            return UrlParseOutcome::Malformed;
        }
        &after_slashes[path_off..]
    } else {
        after_colon
    };
    let (raw_path, raw_query, entity_raw_query) = split_path_and_query(rest);
    finalize_url_parts(SplitUrlParts {
        scheme: Some(cand_scheme),
        authority: None,
        raw_path,
        raw_query,
        entity_raw_query,
    })
}

fn parse_url_structure(raw_url: &str) -> UrlParseOutcome<'_> {
    if has_ascii_control_byte(raw_url.as_bytes()) {
        return UrlParseOutcome::Malformed;
    }
    let trimmed = raw_url.trim_matches(' ');
    if trimmed.is_empty() {
        return UrlParseOutcome::Empty;
    }
    let bytes = trimmed.as_bytes();
    if bytes[0] == b'\\' || (bytes.len() >= 2 && bytes[0] == b'/' && bytes[1] == b'\\') {
        return UrlParseOutcome::Malformed;
    }
    if bytes.len() >= 2 && bytes[0] == b'/' && bytes[1] == b'/' {
        let rest = &trimmed[2..];
        let auth_end = match rest.find(['/', '?', '#']) {
            Some(pos) => pos,
            None => rest.len(),
        };
        let authority = &rest[..auth_end];
        if validate_authority_host(authority).is_none() {
            return UrlParseOutcome::Malformed;
        }
        let (raw_path, raw_query, entity_raw_query) = split_path_and_query(&rest[auth_end..]);
        return finalize_url_parts(SplitUrlParts {
            scheme: Some(""),
            authority: Some(authority),
            raw_path,
            raw_query,
            entity_raw_query,
        });
    }

    let first_delim = match trimmed.find(['/', '\\', '?', '#']) {
        Some(pos) => pos,
        None => trimmed.len(),
    };
    if let Some(colon_idx) = trimmed[..first_delim].find(':') {
        let cand_scheme = &trimmed[..colon_idx];
        if is_valid_scheme_prefix(cand_scheme) {
            return parse_schemed_url_structure(cand_scheme, &trimmed[colon_idx + 1..]);
        }
    }

    let (raw_path, raw_query, entity_raw_query) = split_path_and_query(trimmed);
    finalize_url_parts(SplitUrlParts {
        scheme: None,
        authority: None,
        raw_path,
        raw_query,
        entity_raw_query,
    })
}

#[derive(Default)]
struct PathInspection {
    touched_kernel_api: bool,
    touched_jsonp_proxy: bool,
    touched_wiki_proxy: bool,
    has_traversal_or_backslash: bool,
    has_api_semicolon_param: bool,
    decoded_inline_query: Option<String>,
}

#[inline]
fn strip_segment_matrix_params(seg: &str) -> &str {
    match seg.split_once(';') {
        Some((before_semi, _params)) => before_semi,
        None => seg,
    }
}

fn is_privileged_api_segment(seg: &str) -> bool {
    let base = strip_segment_matrix_params(seg);
    base.eq_ignore_ascii_case("kernel")
        || base.eq_ignore_ascii_case("telemetry")
        || base.eq_ignore_ascii_case("status")
        || base.eq_ignore_ascii_case("apps")
}

fn check_segment_stack(stack: &[&str], path_has_semi: bool, out: &mut PathInspection) {
    let Some(&first) = stack.first() else {
        return;
    };
    if !strip_segment_matrix_params(first).eq_ignore_ascii_case("api") {
        return;
    }
    if path_has_semi {
        // Reject `;params` anywhere inside `/api/*` paths fail-closed.
        out.has_api_semicolon_param = true;
        out.touched_kernel_api = true;
    }
    let Some(&second_raw) = stack.get(1) else {
        return;
    };
    let second = strip_segment_matrix_params(second_raw);
    if is_privileged_api_segment(second) {
        out.touched_kernel_api = true;
    } else if starts_with_ignore_ascii_case(second, "jsonp_fetch")
        || starts_with_ignore_ascii_case(second, "proxy_fetch")
    {
        out.touched_jsonp_proxy = true;
    } else if starts_with_ignore_ascii_case(second, "media_proxy")
        || starts_with_ignore_ascii_case(second, "page_proxy")
        || starts_with_ignore_ascii_case(second, "wiki_proxy")
    {
        out.touched_wiki_proxy = true;
    }
}

fn walk_path_segments(path_str: &str, out: &mut PathInspection) {
    if path_str.contains('\\') {
        out.has_traversal_or_backslash = true;
    }
    let path_has_semi = path_str.contains(';');
    let normalized = path_str.replace('\\', "/");
    let mut stack: Vec<&str> = Vec::new();
    for raw_seg in normalized.split('/') {
        let base_seg = strip_segment_matrix_params(raw_seg);
        if base_seg.is_empty() || base_seg == "." {
            continue;
        }
        if base_seg == ".." {
            out.has_traversal_or_backslash = true;
            stack.pop();
            check_segment_stack(&stack, path_has_semi, out);
        } else {
            stack.push(base_seg);
            check_segment_stack(&stack, path_has_semi, out);
        }
    }
    check_segment_stack(&stack, path_has_semi, out);
}

fn inspect_url_path(raw_path: &str) -> Option<PathInspection> {
    let dec_bytes = percent_decode_convergent(raw_path.as_bytes())?;
    let dec_str = utf8_str_opt(&dec_bytes)?;
    let mut out = PathInspection::default();
    walk_path_segments(raw_path, &mut out);

    let before_frag = strip_url_fragment(dec_str);
    if dec_str.contains('#') || before_frag.contains('?') {
        out.has_traversal_or_backslash = true;
    }
    if let Some((dec_path_only, inline_q)) = before_frag.split_once('?') {
        out.decoded_inline_query = Some(inline_q.to_string());
        walk_path_segments(dec_path_only, &mut out);
    }
    walk_path_segments(before_frag, &mut out);
    Some(out)
}

fn push_dedup(list: &mut Vec<String>, candidate: &str) {
    let clean = candidate.trim_matches(' ');
    if !clean.is_empty() && !list.iter().any(|existing| existing == clean) {
        list.push(clean.to_string());
    }
}

fn collect_query_url_values_into(
    query: &str,
    is_wiki_proxy: bool,
    urls: &mut Vec<String>,
) -> Option<()> {
    if has_ascii_control_byte(query.as_bytes()) {
        return None;
    }
    if is_wiki_proxy {
        if let Some(pos) = find_ignore_ascii_case(query, "url=") {
            let tail = &query[pos + 4..];
            let once_bytes = percent_decode_once(tail.as_bytes(), false);
            if has_ascii_control_byte(&once_bytes) {
                return None;
            }
            let once_str = utf8_str_opt(&once_bytes)?;
            let unesc = unescape_html_entities(once_str)?;
            push_dedup(urls, &unesc);
            let conv_str = percent_decode_url_preserving_query_ws(&unesc)?;
            let conv_unesc = unescape_html_entities(&conv_str)?;
            push_dedup(urls, &conv_unesc);
        }
    }
    for pair in query.split('&').chain(query.split(['&', ';'])) {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match pair.split_once('=') {
            Some(kv) => kv,
            None => (pair, ""),
        };
        let key_once = percent_decode_once(raw_k.as_bytes(), true);
        let key_conv = percent_decode_convergent(&key_once)?;
        let val_once_bytes = percent_decode_once(raw_v.as_bytes(), true);
        if has_ascii_control_byte(&val_once_bytes) {
            return None;
        }
        if !key_conv.eq_ignore_ascii_case(b"url") {
            continue;
        }
        let val_once_str = utf8_str_opt(&val_once_bytes)?;
        let val_conv_str = percent_decode_url_preserving_query_ws(val_once_str)?;
        if is_wiki_proxy {
            let u1 = unescape_html_entities(val_once_str)?;
            push_dedup(urls, &u1);
            let u2 = unescape_html_entities(&val_conv_str)?;
            push_dedup(urls, &u2);
        } else {
            push_dedup(urls, val_once_str);
            if val_conv_str != val_once_str {
                push_dedup(urls, &val_conv_str);
            }
        }
    }
    Some(())
}

fn extract_proxy_inner_urls(
    raw_query: Option<&str>,
    entity_raw_query: Option<&str>,
    inline_query: Option<&str>,
    is_wiki_proxy: bool,
) -> Option<Vec<String>> {
    let mut urls = Vec::new();
    if let Some(q) = raw_query {
        collect_query_url_values_into(q, is_wiki_proxy, &mut urls)?;
    }
    if let Some(iq) = inline_query {
        collect_query_url_values_into(iq, is_wiki_proxy, &mut urls)?;
    }
    if urls.is_empty() {
        return Some(urls);
    }
    if let Some(eq) = entity_raw_query {
        collect_query_url_values_into(eq, is_wiki_proxy, &mut urls)?;
    }
    Some(urls)
}

fn is_kernel_privileged_api_url_inner(url: &str, depth: usize) -> bool {
    if depth > MAX_JSONP_UNWRAP_DEPTH {
        return true;
    }
    let parts = match parse_url_structure(url) {
        UrlParseOutcome::Empty => return false,
        UrlParseOutcome::Malformed => return true,
        UrlParseOutcome::Valid(p) => p,
    };
    if parts.scheme.is_none() && parts.authority.is_none() && url.contains('%') {
        let Some(decoded) = percent_decode_url_preserving_query_ws(url) else {
            return true;
        };
        if decoded != url {
            match parse_url_structure(&decoded) {
                UrlParseOutcome::Malformed => return true,
                UrlParseOutcome::Valid(dp) if dp.scheme.is_some() || dp.authority.is_some() => {
                    return is_kernel_privileged_api_url_inner(&decoded, depth + 1);
                }
                _ => {}
            }
        }
    }
    let Some(insp) = inspect_url_path(parts.raw_path) else {
        return true;
    };
    if insp.touched_kernel_api {
        return true;
    }
    if insp.touched_jsonp_proxy || insp.touched_wiki_proxy {
        let Some(inner_urls) = extract_proxy_inner_urls(
            parts.raw_query,
            parts.entity_raw_query,
            insp.decoded_inline_query.as_deref(),
            insp.touched_wiki_proxy,
        ) else {
            return true;
        };
        if inner_urls.is_empty() {
            return true;
        }
        return inner_urls.iter().any(|inner| {
            is_kernel_privileged_api_url_inner(inner, depth + 1)
                || (insp.touched_wiki_proxy && is_disallowed_ssrf_url(inner))
        });
    }
    false
}

pub fn is_kernel_privileged_api_url(url: &str) -> bool {
    is_kernel_privileged_api_url_inner(url, 0)
}

/// Returns `true` if an IPv4 address lies in any RFC 6890 non-globally-reachable range
/// (including loopback, RFC 1918, CGNAT, link-local, IETF protocol, benchmark `198.18.0.0/15`,
/// multicast `224.0.0.0/4`, and reserved `240.0.0.0/4`).
pub const fn is_disallowed_ssrf_ipv4(ip: [u8; 4]) -> bool {
    ip[0] == 0
        || ip[0] == 10
        || (ip[0] == 100 && (ip[1] & 0xC0) == 64)
        || ip[0] == 127
        || (ip[0] == 169 && ip[1] == 254)
        || (ip[0] == 172 && (ip[1] & 0xF0) == 16)
        || (ip[0] == 192 && ip[1] == 0 && ip[2] == 0)
        || (ip[0] == 192 && ip[1] == 168)
        || (ip[0] == 198 && (ip[1] & 0xFE) == 18)
        || ip[0] >= 224
}

/// Returns `true` if an IPv6 address lies in any RFC 6890 special-purpose/transition/private block:
/// `::/128`, `::1/128`, `::/96`, SIIT `::ffff:0:0:0/96`, mapped disallowed `::ffff:0:0/96`,
/// NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, discard `100::/64`, Teredo `2001::/32`,
/// 6to4 `2002::/16`, ULA `fc00::/7`, link-local `fe80::/10`, and multicast `ff00::/8`.
pub const fn is_disallowed_ssrf_ipv6(w: [u16; 8]) -> bool {
    if (w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 0 && w[5] == 0)
        || (w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 0xffff && w[5] == 0)
        || (w[0] == 0x0064
            && w[1] == 0xff9b
            && ((w[2] == 0 && w[3] == 0 && w[4] == 0 && w[5] == 0) || w[2] == 0x0001))
        || (w[0] == 0x0100 && w[1] == 0 && w[2] == 0 && w[3] == 0)
        || (w[0] == 0x2001 && w[1] == 0x0000)
        || w[0] == 0x2002
        || (w[0] & 0xfe00) == 0xfc00
        || (w[0] & 0xffc0) == 0xfe80
        || (w[0] & 0xff00) == 0xff00
    {
        return true;
    }
    if w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[4] == 0 && w[5] == 0xffff {
        return is_disallowed_ssrf_ipv4([
            (w[6] >> 8) as u8,
            w[6] as u8,
            (w[7] >> 8) as u8,
            w[7] as u8,
        ]);
    }
    false
}

/// Returns `true` if `authority_or_host` resolves syntactically to a disallowed RFC 6890 IPv4/IPv6,
/// `localhost`/`.localhost`, or malformed/non-canonical numeric SSRF host.
pub fn is_disallowed_ssrf_host(authority_or_host: &str) -> bool {
    let trimmed = authority_or_host.trim();
    if trimmed.is_empty() || has_ascii_control_byte(trimmed.as_bytes()) {
        return true;
    }
    let host_owned =
        if trimmed.contains(':') && !trimmed.starts_with('[') && trimmed.matches(':').count() > 1 {
            trimmed.to_ascii_lowercase()
        } else {
            let Some(h) = validate_authority_host(trimmed) else {
                return true;
            };
            h
        };
    let clean = host_owned.trim_end_matches('.');
    if clean.is_empty() {
        return true;
    }
    if let Some(v6_str) = clean
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .or_else(|| clean.contains(':').then_some(clean))
    {
        return match v6_str.parse::<core::net::Ipv6Addr>() {
            Ok(addr) => is_disallowed_ssrf_ipv6(addr.segments()),
            Err(_v6_err) => true,
        };
    }
    if clean == "localhost"
        || clean.ends_with(".localhost")
        || matches!(clean, "127.0.0.1" | "10.0.2.2" | "10.0.2.15")
    {
        return true;
    }
    match clean.parse::<core::net::Ipv4Addr>() {
        Ok(v4) => {
            is_disallowed_ssrf_ipv4(v4.octets())
                || clean.split('.').any(|o| o.len() > 1 && o.starts_with('0'))
        }
        Err(_not_v4) => {
            if clean.split('.').any(str::is_empty) {
                return true;
            }
            let last = match clean.rsplit_once('.') {
                Some((_prefix, tail)) => tail,
                None => clean,
            };
            last.bytes().all(|b| b.is_ascii_digit())
                || (last.len() >= 2
                    && (last.starts_with("0x") || last.starts_with("0X"))
                    && last[2..].bytes().all(|b| b.is_ascii_hexdigit()))
        }
    }
}

fn is_disallowed_ssrf_url(url: &str) -> bool {
    match parse_url_structure(url) {
        UrlParseOutcome::Valid(p) => p.authority.is_some_and(is_disallowed_ssrf_host),
        UrlParseOutcome::Malformed => true,
        UrlParseOutcome::Empty => false,
    }
}

pub(crate) fn is_local_kernel_target_host(url: &str) -> bool {
    let UrlParseOutcome::Valid(parts) = parse_url_structure(url) else {
        return false;
    };
    if parts.scheme.is_none() && parts.authority.is_none() {
        if url.contains('%') {
            let Some(decoded) = percent_decode_url_preserving_query_ws(url) else {
                return false;
            };
            if decoded != url {
                match parse_url_structure(&decoded) {
                    UrlParseOutcome::Malformed => return false,
                    UrlParseOutcome::Valid(dp) if dp.scheme.is_some() || dp.authority.is_some() => {
                        return is_local_kernel_target_host(&decoded);
                    }
                    _ => {}
                }
            }
        }
        return true;
    }
    let (Some(scheme), Some(raw_auth)) = (parts.scheme, parts.authority) else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let Some(host_lower) = validate_authority_host(raw_auth) else {
        return false;
    };
    matches!(
        host_lower.as_str(),
        "127.0.0.1" | "[::1]" | "10.0.2.2" | "10.0.2.15" | "localhost"
    )
}

fn is_trusted_shell_origin(origin: Option<&str>) -> bool {
    matches!(origin.map(str::trim), Some(u) if u.eq_ignore_ascii_case("about:desktop"))
}

fn is_kernel_rpc_authorized_inner(url: &str, current_origin: Option<&str>, depth: usize) -> bool {
    if depth > MAX_JSONP_UNWRAP_DEPTH {
        return false;
    }
    if !is_kernel_privileged_api_url_inner(url, depth) {
        return true;
    }
    if !is_trusted_shell_origin(current_origin) || !is_local_kernel_target_host(url) {
        return false;
    }
    let UrlParseOutcome::Valid(parts) = parse_url_structure(url) else {
        return false;
    };
    let Some(insp) = inspect_url_path(parts.raw_path) else {
        return false;
    };
    if insp.has_traversal_or_backslash || insp.has_api_semicolon_param || insp.touched_wiki_proxy {
        return false;
    }
    if insp.touched_jsonp_proxy {
        if parts.raw_query.is_some_and(|q| q.contains(';'))
            || parts.entity_raw_query.is_some_and(|q| q.contains(';'))
        {
            return false;
        }
        let Some(inner_urls) = extract_proxy_inner_urls(
            parts.raw_query,
            parts.entity_raw_query,
            insp.decoded_inline_query.as_deref(),
            false,
        ) else {
            return false;
        };
        return !inner_urls.is_empty()
            && inner_urls.iter().all(|inner| {
                is_local_kernel_target_host(inner)
                    && is_kernel_rpc_authorized_inner(inner, current_origin, depth + 1)
            });
    }
    true
}

pub fn is_kernel_rpc_authorized(url: &str, current_webview_url: Option<&str>) -> bool {
    is_kernel_rpc_authorized_inner(url, current_webview_url, 0)
}

pub(crate) fn extract_serialized_http_origin(raw_url: &str) -> Option<String> {
    let UrlParseOutcome::Valid(parts) = parse_url_structure(raw_url) else {
        return None;
    };
    let (Some(raw_scheme), Some(raw_auth)) = (parts.scheme, parts.authority) else {
        return None;
    };
    let is_https = if raw_scheme.eq_ignore_ascii_case("https") {
        true
    } else if raw_scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return None;
    };
    let host_lower = validate_authority_host(raw_auth)?;
    let dec_bytes = percent_decode_convergent(raw_auth.as_bytes())?;
    let dec_auth = utf8_str_opt(&dec_bytes)?;
    let port_opt = if dec_auth.starts_with('[') {
        let close = dec_auth.find(']')?;
        dec_auth[close + 1..].strip_prefix(':')
    } else {
        dec_auth.split_once(':').map(|(_, p)| p)
    };
    let scheme_lower = if is_https { "https" } else { "http" };
    let default_port = if is_https { "443" } else { "80" };
    match port_opt {
        Some(p) if p != default_port => Some(format!("{scheme_lower}://{host_lower}:{p}")),
        _ => Some(format!("{scheme_lower}://{host_lower}")),
    }
}

/// Returns `true` when `url` targets the local `/api/jsonp_fetch` proxy route
/// (including percent-encoded, `..`-normalized, or matrix-parameter variants).
pub fn is_jsonp_proxy_url(url: &str) -> bool {
    let parts = match parse_url_structure(url) {
        UrlParseOutcome::Empty => return false,
        UrlParseOutcome::Malformed => return false,
        UrlParseOutcome::Valid(p) => p,
    };
    if parts.scheme.is_none() && parts.authority.is_none() && url.contains('%') {
        if let Some(decoded) = percent_decode_url_preserving_query_ws(url) {
            if decoded != url {
                if let UrlParseOutcome::Valid(dp) = parse_url_structure(&decoded) {
                    if dp.scheme.is_some() || dp.authority.is_some() {
                        return is_jsonp_proxy_url(&decoded);
                    }
                }
            }
        }
    }
    inspect_url_path(parts.raw_path).is_some_and(|insp| insp.touched_jsonp_proxy)
}

/// Returns `true` iff `serialized_origin` is allowed to invoke `/api/jsonp_fetch`:
/// strictly `"about:desktop"` or a local loopback/gateway tuple origin (never `"null"` or remote).
pub(crate) fn is_trusted_jsonp_origin(serialized_origin: &str) -> bool {
    let trimmed = serialized_origin.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    if trimmed.eq_ignore_ascii_case("about:desktop") {
        return true;
    }
    extract_serialized_http_origin(trimmed)
        .is_some_and(|canon| is_local_kernel_target_host(&format!("{canon}/")))
}

fn escape_html_attr_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

/// Computes a safe, HTML-attribute-escaped `<base href="...">` tag for a validated `http(s)://`
/// `logical_origin` URL (stripping `#fragment` and ensuring a root `/` when path is empty).
pub(crate) fn compute_safe_http_base_tag(logical_origin: &str) -> Option<String> {
    let trimmed = logical_origin.trim();
    if trimmed.is_empty() || has_ascii_control_byte(trimmed.as_bytes()) {
        return None;
    }
    let canon_origin = extract_serialized_http_origin(trimmed)?;
    let UrlParseOutcome::Valid(parts) = parse_url_structure(trimmed) else {
        return None;
    };
    let path = if parts.raw_path.is_empty() {
        "/"
    } else if parts.raw_path.starts_with('/') {
        parts.raw_path
    } else {
        return None;
    };
    if has_ascii_control_byte(path.as_bytes()) {
        return None;
    }
    let mut href = String::with_capacity(canon_origin.len() + path.len() + 16);
    href.push_str(&canon_origin);
    href.push_str(path);
    if let Some(q) = parts.raw_query {
        if has_ascii_control_byte(q.as_bytes()) {
            return None;
        }
        href.push('?');
        href.push_str(q);
    }
    Some(format!("<base href=\"{}\">", escape_html_attr_value(&href)))
}
