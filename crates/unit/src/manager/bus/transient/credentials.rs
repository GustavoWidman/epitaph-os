use super::*;

// Credential IDs must work both as filenames and in LISTEN_FDNAMES.
pub(super) fn fd_name(name: &str) -> bool {
    name.len() <= 255
        && name
            .bytes()
            .all(|b| b.is_ascii() && !b.is_ascii_control() && b != b':')
}

fn valid(name: &str) -> bool {
    fd_name(name) && !matches!(name, "" | "." | "..") && !name.contains('/')
}

pub(super) fn setting(key: &str, value: &Value) -> Result<String, Failure> {
    let signature = if key == "SetCredential" {
        "(say)"
    } else {
        "(ss)"
    };
    let mut lines = Vec::new();
    for item in array(value, signature)? {
        let [Str(id), data] = fields(item)? else {
            return Err(invalid());
        };
        if !valid(id) {
            return Err(bad(format!("Credential ID is invalid: {id}")));
        }
        let source = match (key, data) {
            ("LoadCredential", Str(path)) => {
                if path.starts_with('/') {
                    absolute(path)
                        .map_err(|_| bad(format!("Credential source is invalid: {path}")))?
                } else if valid(path) {
                    literal(path)?
                } else {
                    return Err(bad(format!("Credential source is invalid: {path}")));
                }
            }
            ("SetCredential", Bytes(bytes)) => {
                // The unit reader decodes C escapes into UTF-8. Only the ID
                // undergoes specifier expansion, never the credential data.
                let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
                if text.contains('\0') {
                    return Err(invalid());
                }
                let mut escaped = process::escape(text, false, true)
                    .replace("%%", "%")
                    .replace("\\\"", "\\042");
                if escaped.ends_with(' ') {
                    escaped.pop();
                    escaped.push_str("\\040");
                }
                escaped
            }
            _ => return Err(invalid()),
        };
        lines.push(format!("{key}={}:{source}", id.replace('%', "%%")));
    }
    Ok(lines_or_reset(key, lines))
}
