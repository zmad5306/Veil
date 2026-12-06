//! Fail-closed UNO command guard enforced by both `veil-lok-worker` and
//! `veil-desktop` (`#97`).
//!
//! Security model (defense-in-depth):
//! 1. Strict syntax check: `.uno:<Identifier>` (`<= 128` bytes, ASCII
//!    `[A-Za-z0-9_]` only — rejects `?` query-string smuggling, whitespace,
//!    slashes, NULs, and control characters).
//! 2. Explicit case-insensitive high-risk denylist blocking host filesystem,
//!    export, printing, macro/script, external hyperlink, mail, and lifecycle
//!    escape commands.
//! 3. Strict fail-closed allowlist covering only vetted Writer, Calc, and
//!    Impress in-document editing commands. Any unknown command is rejected.
//! 4. Recursive JSON argument sanitization rejecting dangerous URI/path
//!    schemes (`file://`, `http://`, `https://`, `ftp://`, `smb://`,
//!    `vnd.sun.star.script:`, `macro:`, `javascript:`, `data:`, UNC `\\`).

use serde_json::Value;
use thiserror::Error;

/// Maximum permitted byte length of a `.uno:*` command string.
pub const MAX_UNO_COMMAND_BYTES: usize = 128;

/// Maximum permitted byte length of `arguments_json` for a UNO command (16 KiB).
pub const MAX_UNO_ARGUMENTS_JSON_BYTES: usize = 16 * 1024;

/// Maximum JSON nesting depth inspected during recursive argument sanitization.
const MAX_JSON_NESTING_DEPTH: usize = 16;

/// Error returned when a UNO command, query, cell address, or argument payload
/// fails fail-closed security validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UnoGuardError {
    /// Command string was empty, too long, malformed, or lacked `.uno:` prefix.
    #[error("malformed UNO command: {0}")]
    MalformedCommand(String),

    /// Command matched the explicit high-risk host-escape denylist.
    #[error("forbidden dangerous UNO command: {0}")]
    ForbiddenCommand(String),

    /// Command is not on the vetted fail-closed allowlist.
    #[error("UNO command is not allowlisted: {0}")]
    NotAllowlisted(String),

    /// JSON arguments exceeded bounds, failed parsing, or contained a forbidden URI/path.
    #[error("invalid UNO command arguments: {0}")]
    InvalidArguments(String),

    /// Cell address failed strict spreadsheet reference validation.
    #[error("invalid cell address: {0}")]
    InvalidCellAddress(String),
}

/// Case-insensitive high-risk UNO command suffixes (without the `.uno:` prefix)
/// that must ALWAYS be rejected fail-closed.
const DANGEROUS_UNO_SUFFIXES: &[&str] = &[
    // File open / save / export / print / lifecycle host escapes
    "open",
    "openremote",
    "openfromwriter",
    "openfromcalc",
    "openfromimpress",
    "openurl",
    "save",
    "saveas",
    "saveasremote",
    "saveastemplate",
    "saveacopy",
    "saveall",
    "exportto",
    "exporttopdf",
    "exportdirecttopdf",
    "exporttoepub",
    "exportdirecttoepub",
    "print",
    "printdefault",
    "printersetup",
    "reload",
    "newdoc",
    "adddirect",
    "quit",
    "closedoc",
    "closewin",
    "sendmail",
    "sendmaildocaspdf",
    "sendmaildocasooo",
    "sendmaildocasms",
    "mailmergewizard",
    // Macros / scripting / IDE
    "runmacro",
    "basicideappear",
    "macrodialog",
    "macroorganizer",
    "scriptorganizer",
    "loadbasic",
    "macrorecorder",
    "choosemacro",
    // External hyperlinks / host filesystem / network / config dialogs
    "openhyperlinkoncursor",
    "followhyperlink",
    "edithyperlink",
    "hyperlinkdialog",
    "insertgraphic",
    "insertdoc",
    "insertfile",
    "insertobject",
    "insertobjectole",
    "insertobjectfloatingframe",
    "insertavmedia",
    "insertsound",
    "insertvideo",
    "insertexternaldatasource",
    "managelinks",
    "optionstreedialog",
    "configuredialog",
];

/// Strict fail-closed allowlist of vetted in-document UNO commands covering
/// Writer (`.docx`), Calc (`.xlsx`), and Impress (`.pptx`) for `#96` and `#97`.
const ALLOWED_UNO_COMMANDS: &[&str] = &[
    // Shared editing, formatting, color & internal session clipboard
    ".uno:Undo",
    ".uno:Redo",
    ".uno:Cut",
    ".uno:Copy",
    ".uno:Paste",
    ".uno:PasteUnformatted",
    ".uno:SelectAll",
    ".uno:Bold",
    ".uno:Italic",
    ".uno:Underline",
    ".uno:Strikeout",
    ".uno:SuperScript",
    ".uno:SubScript",
    ".uno:CharFontName",
    ".uno:FontHeight",
    ".uno:Grow",
    ".uno:Shrink",
    ".uno:Color",
    ".uno:FontColor",
    ".uno:BackColor",
    ".uno:CharBackColor",
    ".uno:BackgroundColor",
    ".uno:ResetAttributes",
    // Alignment, lists, styles & Writer controls
    ".uno:LeftPara",
    ".uno:CenterPara",
    ".uno:RightPara",
    ".uno:JustifyPara",
    ".uno:AlignLeft",
    ".uno:AlignHorizontalCenter",
    ".uno:AlignRight",
    ".uno:AlignBlock",
    ".uno:DefaultBullet",
    ".uno:DefaultNumbering",
    ".uno:IncrementIndent",
    ".uno:DecrementIndent",
    ".uno:StyleApply",
    ".uno:ParaStyle",
    ".uno:SpacePara1",
    ".uno:SpacePara15",
    ".uno:SpacePara2",
    ".uno:InsertTable",
    ".uno:InsertRowsBefore",
    ".uno:InsertRowsAfter",
    ".uno:InsertColumnsBefore",
    ".uno:InsertColumnsAfter",
    ".uno:DeleteRows",
    ".uno:DeleteColumns",
    ".uno:DeleteTable",
    ".uno:InsertPagebreak",
    ".uno:InsertTextFrame",
    // Calc spreadsheet editing, formulas & sheet tabs
    ".uno:GoToCell",
    ".uno:EnterString",
    ".uno:NumberFormatValue",
    ".uno:NumberFormatStandard",
    ".uno:NumberFormatCurrency",
    ".uno:NumberFormatPercent",
    ".uno:NumberFormatDecimal",
    ".uno:NumberFormatDate",
    ".uno:NumberFormatIncDecimals",
    ".uno:NumberFormatDecDecimals",
    ".uno:WrapText",
    ".uno:ToggleMergeCells",
    ".uno:Insert",
    ".uno:Remove",
    ".uno:Name",
    ".uno:JumpToTable",
    ".uno:Calculate",
    ".uno:CalculateHard",
    ".uno:SortAscending",
    ".uno:SortDescending",
    ".uno:ClearContents",
    // Impress slide management & text boxes
    ".uno:InsertPage",
    ".uno:DuplicatePage",
    ".uno:DeletePage",
    ".uno:MovePageUp",
    ".uno:MovePageDown",
    ".uno:InsertText",
    ".uno:Text",
    ".uno:DrawText",
    ".uno:AssignLayout",
];

/// Read-only `getCommandValues` query allowlist.
const ALLOWED_COMMAND_VALUES_QUERIES: &[&str] = &[
    ".uno:CellFormula",
    ".uno:CharFontName",
    ".uno:StyleApply",
    ".uno:ViewAnnotations",
];

/// Forbidden URI / path schemes rejected recursively inside `arguments_json`.
const FORBIDDEN_ARG_PATTERNS: &[&str] = &[
    "file:",
    "http://",
    "https://",
    "ftp://",
    "ftps://",
    "sftp://",
    "smb://",
    "nfs://",
    "dav://",
    "davs://",
    "ldap://",
    "ldaps://",
    "vnd.sun.star.",
    "macro:",
    "javascript:",
    "data:",
    "service:",
    "slot:",
    "private:",
    "\\\\",
];

/// Returns `true` if `command` matches the explicit high-risk host-escape
/// denylist (case-insensitively, even if accompanied by `?` query parameters or
/// surrounding whitespace).
#[must_use]
pub fn is_dangerous_uno_command(command: &str) -> bool {
    let trimmed = command.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("macro:")
        || lower.starts_with("vnd.sun.star.")
        || lower.starts_with("file:")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("slot:")
        || lower.starts_with("service:")
        || lower.starts_with("private:")
    {
        return true;
    }

    let Some(rest) = lower.strip_prefix(".uno:") else {
        return false;
    };
    let base = rest.split(['?', '#', ' ', '\t']).next().unwrap_or("");
    DANGEROUS_UNO_SUFFIXES.contains(&base)
}

/// Validates a `postUnoCommand` invocation fail-closed against syntax rules,
/// the explicit high-risk denylist, the vetted allowlist, and recursive JSON
/// argument sanitization.
pub fn validate_uno_command(
    command: &str,
    arguments_json: Option<&str>,
) -> Result<(), UnoGuardError> {
    if is_dangerous_uno_command(command) {
        return Err(UnoGuardError::ForbiddenCommand(sanitize_for_error(command)));
    }

    validate_uno_command_syntax(command)?;

    if !ALLOWED_UNO_COMMANDS.contains(&command) {
        return Err(UnoGuardError::NotAllowlisted(sanitize_for_error(command)));
    }

    if let Some(args) = arguments_json {
        validate_uno_arguments_json(command, args)?;
    }

    Ok(())
}

/// Validates a read-only `getCommandValues` query string fail-closed.
pub fn validate_command_values_query(command: &str) -> Result<(), UnoGuardError> {
    if is_dangerous_uno_command(command) {
        return Err(UnoGuardError::ForbiddenCommand(sanitize_for_error(command)));
    }
    validate_uno_command_syntax(command)?;
    if !ALLOWED_COMMAND_VALUES_QUERIES.contains(&command) {
        return Err(UnoGuardError::NotAllowlisted(sanitize_for_error(command)));
    }
    Ok(())
}

/// Validates a Calc cell address (e.g., `"A1"`, `"$B$12"`, `"AA100"`, or
/// `"Sheet1.A3"`).
pub fn validate_cell_address(address: &str) -> Result<(), UnoGuardError> {
    if address.is_empty() || address.len() > 64 {
        return Err(UnoGuardError::InvalidCellAddress(
            "cell address length out of range".to_owned(),
        ));
    }
    if address.chars().any(|c| c.is_control() || c == '\0') {
        return Err(UnoGuardError::InvalidCellAddress(
            "cell address contains control characters".to_owned(),
        ));
    }

    let cell_part = match address.rsplit_once('.') {
        Some((sheet, cell)) => {
            if sheet.is_empty()
                || !sheet
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err(UnoGuardError::InvalidCellAddress(
                    "invalid sheet prefix".to_owned(),
                ));
            }
            cell
        }
        None => address,
    };

    let mut chars = cell_part.chars().peekable();
    if chars.peek() == Some(&'$') {
        let _ = chars.next();
    }
    let mut col_len = 0usize;
    while let Some(&c) = chars.peek() {
        if c.is_ascii_alphabetic() {
            col_len += 1;
            let _ = chars.next();
        } else {
            break;
        }
    }
    if col_len == 0 || col_len > 3 {
        return Err(UnoGuardError::InvalidCellAddress(
            "column designator must be 1..=3 ASCII letters".to_owned(),
        ));
    }
    if chars.peek() == Some(&'$') {
        let _ = chars.next();
    }
    let row_str: String = chars.collect();
    if row_str.is_empty()
        || row_str.len() > 7
        || row_str.starts_with('0')
        || !row_str.chars().all(|c| c.is_ascii_digit())
    {
        return Err(UnoGuardError::InvalidCellAddress(
            "row designator must be a positive integer".to_owned(),
        ));
    }

    Ok(())
}

fn validate_uno_command_syntax(command: &str) -> Result<(), UnoGuardError> {
    if command.is_empty() || command.len() > MAX_UNO_COMMAND_BYTES {
        return Err(UnoGuardError::MalformedCommand(
            "command length out of bounds".to_owned(),
        ));
    }
    if command
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\0')
    {
        return Err(UnoGuardError::MalformedCommand(
            "command contains whitespace or control characters".to_owned(),
        ));
    }
    let Some(suffix) = command.strip_prefix(".uno:") else {
        return Err(UnoGuardError::MalformedCommand(
            "command must start with `.uno:`".to_owned(),
        ));
    };
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(UnoGuardError::MalformedCommand(
            "command suffix must contain only ASCII `[A-Za-z0-9_]`".to_owned(),
        ));
    }
    Ok(())
}

/// Unconditional URI/path patterns forbidden even inside `.uno:EnterString`
/// Calc cell text (checked against both raw lowercased text and whitespace/control-stripped text).
const FORBIDDEN_CALC_URI_PATTERNS: &[&str] = &[
    "http://",
    "https://",
    "ftp://",
    "ftps://",
    "sftp://",
    "smb://",
    "nfs://",
    "dav://",
    "davs://",
    "ldap://",
    "ldaps://",
    "file:/",
    "macro:/",
    "vnd.sun.star.",
    "javascript:",
    "data:text/",
    "data:application/",
    "data:image/",
    "data:audio/",
    "data:video/",
    "data:;base64,",
    "\\\\",
];

/// Colon-delimited schemes that are forbidden inside Calc cell text when
/// immediately followed by a non-whitespace URI/target token (e.g. `slot:5502`,
/// `private:factory/swriter`, `service:com.sun.star.frame.Desktop`,
/// `data:text/html,...`, `macro:Standard.Mod.Main`, `file:C:\...`), without
/// falsely rejecting benign cell prose such as `"Data: 100"`, `"File: Q1"`,
/// `"Service: IT"`, or `"Private: notes"`.
const FORBIDDEN_CALC_COLON_SCHEMES: &[&str] =
    &["file:", "macro:", "data:", "service:", "slot:", "private:"];

/// Dangerous Calc formula functions capable of host command execution, external
/// network exfiltration, or hyperlink navigation.
const DANGEROUS_CALC_FORMULA_FUNCTIONS: &[&str] = &["dde", "webservice", "hyperlink", "rtd"];

fn validate_uno_arguments_json(command: &str, args: &str) -> Result<(), UnoGuardError> {
    if args.len() > MAX_UNO_ARGUMENTS_JSON_BYTES {
        return Err(UnoGuardError::InvalidArguments(format!(
            "arguments_json exceeds maximum of {MAX_UNO_ARGUMENTS_JSON_BYTES} bytes"
        )));
    }
    if args.contains('\0') {
        return Err(UnoGuardError::InvalidArguments(
            "arguments_json contains NUL byte".to_owned(),
        ));
    }

    let parsed: Value = serde_json::from_str(args).map_err(|_| {
        UnoGuardError::InvalidArguments("arguments_json is not valid JSON".to_owned())
    })?;
    if !parsed.is_object() {
        return Err(UnoGuardError::InvalidArguments(
            "arguments_json must be a JSON object".to_owned(),
        ));
    }

    let is_enter_string = command == ".uno:EnterString";
    scan_json_value(&parsed, 0, is_enter_string, false)
}

fn scan_json_value(
    value: &Value,
    depth: usize,
    is_enter_string: bool,
    in_enter_string_name_obj: bool,
) -> Result<(), UnoGuardError> {
    if depth > MAX_JSON_NESTING_DEPTH {
        return Err(UnoGuardError::InvalidArguments(
            "arguments_json exceeds maximum nesting depth".to_owned(),
        ));
    }
    match value {
        Value::String(s) => scan_json_string(s),
        Value::Array(items) => {
            for item in items {
                scan_json_value(item, depth + 1, false, false)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (key, val) in map {
                scan_json_string(key)?;
                if in_enter_string_name_obj
                    && depth == 1
                    && key == "value"
                    && let Value::String(cell_text) = val
                {
                    scan_calc_cell_string(cell_text)?;
                    continue;
                }
                let entering_string_name = is_enter_string && depth == 0 && key == "StringName";
                scan_json_value(val, depth + 1, false, entering_string_name)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

fn scan_json_string(s: &str) -> Result<(), UnoGuardError> {
    if s.contains('\0') {
        return Err(UnoGuardError::InvalidArguments(
            "arguments_json string contains NUL byte".to_owned(),
        ));
    }
    let lower = s.to_ascii_lowercase();
    let normalized: String = lower
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect();
    for forbidden in FORBIDDEN_ARG_PATTERNS {
        if lower.contains(forbidden) || normalized.contains(forbidden) {
            return Err(UnoGuardError::InvalidArguments(format!(
                "arguments_json contains forbidden URI/path pattern `{forbidden}`"
            )));
        }
    }
    Ok(())
}

fn scan_calc_cell_string(s: &str) -> Result<(), UnoGuardError> {
    if s.contains('\0') {
        return Err(UnoGuardError::InvalidArguments(
            "Calc cell text contains NUL byte".to_owned(),
        ));
    }
    let lower = s.to_ascii_lowercase();
    let no_ctrl: String = lower.chars().filter(|c| !c.is_control()).collect();
    let normalized: String = no_ctrl.chars().filter(|c| !c.is_whitespace()).collect();

    for forbidden in FORBIDDEN_CALC_URI_PATTERNS {
        if lower.contains(forbidden) || normalized.contains(forbidden) {
            return Err(UnoGuardError::InvalidArguments(format!(
                "Calc cell text contains forbidden URI/path pattern `{forbidden}`"
            )));
        }
    }
    if normalized.contains("data:") && normalized.contains(";base64,") {
        return Err(UnoGuardError::InvalidArguments(
            "Calc cell text contains forbidden base64 data URI".to_owned(),
        ));
    }

    for scheme in FORBIDDEN_CALC_COLON_SCHEMES {
        if contains_tight_uri_scheme(&no_ctrl, scheme) {
            return Err(UnoGuardError::InvalidArguments(format!(
                "Calc cell text contains forbidden URI/protocol scheme `{scheme}`"
            )));
        }
    }

    scan_calc_formula_functions(&no_ctrl)?;
    Ok(())
}

/// Returns `true` if `text` (lowercased, control-char stripped, spaces preserved)
/// contains `scheme` (e.g. `"private:"`) at a non-alphanumeric boundary
/// immediately followed by a non-whitespace character (distinguishing
/// `private:factory/swriter` and `data:text/html,...` from benign prose like
/// `"Private: notes"` or `"Data: 100"`).
fn contains_tight_uri_scheme(text: &str, scheme: &str) -> bool {
    let bytes = text.as_bytes();
    let mut offset = 0;
    while let Some(rel) = text[offset..].find(scheme) {
        let start = offset + rel;
        let after = start + scheme.len();
        let boundary_before =
            start == 0 || !bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_';
        if boundary_before
            && let Some(next_ch) = text[after..].chars().next()
            && !next_ch.is_whitespace()
        {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn scan_calc_formula_functions(no_ctrl_lower: &str) -> Result<(), UnoGuardError> {
    let trimmed = no_ctrl_lower.trim_start();
    let is_formula = trimmed.starts_with(['=', '+', '-', '@']);
    if !is_formula {
        return Ok(());
    }
    let bytes = trimmed.as_bytes();
    for func in DANGEROUS_CALC_FORMULA_FUNCTIONS {
        let mut offset = 0;
        while let Some(rel) = trimmed[offset..].find(func) {
            let start = offset + rel;
            let after = start + func.len();
            let boundary_before = start == 0
                || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_');
            if boundary_before {
                let rest = trimmed[after..].trim_start();
                if rest.starts_with('(') {
                    return Err(UnoGuardError::InvalidArguments(format!(
                        "Calc formula contains forbidden function `{func}(`"
                    )));
                }
            }
            offset = start + 1;
        }
    }
    Ok(())
}

fn sanitize_for_error(command: &str) -> String {
    command
        .chars()
        .take(64)
        .filter(|c| !c.is_control())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_all_high_risk_dangerous_commands_case_insensitively() {
        let dangerous = [
            ".uno:Open",
            ".UNO:OPEN",
            ".uno:Save",
            ".uno:SaveAs",
            ".uno:saveas",
            ".uno:SaveAs?URL=file:///tmp/exfil.docx",
            ".uno:SaveACopy",
            ".uno:SaveAll",
            ".uno:ExportTo",
            ".uno:ExportToPDF",
            ".uno:ExportDirectToPDF",
            ".uno:ExportToEPUB",
            ".uno:Print",
            ".uno:print",
            ".uno:PrintDefault",
            ".uno:PrinterSetup",
            ".uno:RunMacro",
            ".uno:BasicIDEAppear",
            ".uno:MacroOrganizer",
            ".uno:ScriptOrganizer",
            ".uno:OpenHyperlinkOnCursor",
            ".uno:OpenUrl",
            ".uno:FollowHyperlink",
            ".uno:InsertGraphic",
            ".uno:InsertDoc",
            ".uno:InsertFile",
            ".uno:InsertObject",
            ".uno:LoadBasic",
            ".uno:SendMail",
            ".uno:SendMailDocAsPDF",
            ".uno:Quit",
            ".uno:CloseDoc",
            ".uno:CloseWin",
            ".uno:Reload",
            ".uno:NewDoc",
            ".uno:OptionsTreeDialog",
            "macro:///Standard.Module1.Main",
            "vnd.sun.star.script:Standard.Module1.Main?language=Basic",
        ];

        for cmd in dangerous {
            assert!(is_dangerous_uno_command(cmd), "expected dangerous: {cmd}");
            let err = validate_uno_command(cmd, None);
            assert!(
                matches!(err, Err(UnoGuardError::ForbiddenCommand(_))),
                "expected ForbiddenCommand for {cmd}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_unknown_and_malformed_commands_fail_closed() {
        assert!(matches!(
            validate_uno_command(".uno:UnknownSecretCommand", None),
            Err(UnoGuardError::NotAllowlisted(_))
        ));
        assert!(matches!(
            validate_uno_command(".uno:Bold?Extra=1", None),
            Err(UnoGuardError::MalformedCommand(_))
        ));
        assert!(matches!(
            validate_uno_command("Bold", None),
            Err(UnoGuardError::MalformedCommand(_))
        ));
        assert!(matches!(
            validate_uno_command(".uno:Bold\n", None),
            Err(UnoGuardError::MalformedCommand(_))
        ));
    }

    #[test]
    fn allows_vetted_writer_calc_impress_commands_and_safe_json() {
        assert!(validate_uno_command(".uno:Bold", None).is_ok());
        assert!(
            validate_uno_command(
                ".uno:EnterString",
                Some(r#"{"StringName":{"type":"string","value":"=SUM(A1:A2)"}}"#)
            )
            .is_ok()
        );
        assert!(
            validate_uno_command(
                ".uno:GoToCell",
                Some(r#"{"ToPoint":{"type":"string","value":"A3"}}"#)
            )
            .is_ok()
        );
        assert!(validate_uno_command(".uno:InsertPage", None).is_ok());
        assert!(validate_command_values_query(".uno:CellFormula").is_ok());
        assert!(validate_command_values_query(".uno:SaveAs").is_err());
    }

    #[test]
    fn rejects_forbidden_uri_schemes_in_arguments_json() {
        let payloads = [
            r#"{"URL":{"type":"string","value":"file:///etc/passwd"}}"#,
            r#"{"URL":{"type":"string","value":"file:/etc/passwd"}}"#,
            r#"{"URL":{"type":"string","value":"fi\tle:///etc/passwd"}}"#,
            r#"{"URL":{"type":"string","value":"file:\r\n//etc/passwd"}}"#,
            r#"{"URL":{"type":"string","value":"java\nscript:alert(1)"}}"#,
            r#"{"URL":{"type":"string","value":"https://evil.example/leak"}}"#,
            r#"{"URL":{"type":"string","value":"http://127.0.0.1:8080/x"}}"#,
            r#"{"URL":{"type":"string","value":"sftp://attacker.invalid/x"}}"#,
            r#"{"URL":{"type":"string","value":"nfs://attacker.invalid/x"}}"#,
            r#"{"URL":{"type":"string","value":"ldap://attacker.invalid/x"}}"#,
            r#"{"URL":{"type":"string","value":"ldaps://attacker.invalid/x"}}"#,
            r#"{"Script":{"type":"string","value":"vnd.sun.star.script:evil"}}"#,
            r#"{"Script":{"type":"string","value":"vnd.sun.star.expand:$BRAND_BASE_DIR"}}"#,
            r#"{"Script":{"type":"string","value":"vnd.sun.star.tdoc:/1/content.xml"}}"#,
            r#"{"Script":{"type":"string","value":"vnd.sun.star.pkg://file/x"}}"#,
            r#"{"Script":{"type":"string","value":"vnd.sun.star.cmd:evil"}}"#,
            r#"{"Cmd":{"type":"string","value":"slot:5502"}}"#,
            r#"{"Cmd":{"type":"string","value":"service:com.sun.star.frame.Desktop"}}"#,
            r#"{"Cmd":{"type":"string","value":"private:factory/swriter"}}"#,
            r#"{"Script":{"type":"string","value":"macro:///evil"}}"#,
            r#"{"Path":{"type":"string","value":"\\\\attacker\\share\\x"}}"#,
            r#"["not-an-object"]"#,
        ];

        for payload in payloads {
            assert!(
                matches!(
                    validate_uno_command(".uno:StyleApply", Some(payload)),
                    Err(UnoGuardError::InvalidArguments(_))
                ),
                "expected InvalidArguments for {payload}"
            );
        }

        // Deeply nested JSON (> MAX_JSON_NESTING_DEPTH = 16) must fail closed.
        let deep = format!("{}1{}", r#"{"a":"#.repeat(18), "}".repeat(18));
        assert!(matches!(
            validate_uno_command(".uno:StyleApply", Some(&deep)),
            Err(UnoGuardError::InvalidArguments(_))
        ));
    }

    #[test]
    fn validates_cell_addresses_strictly() {
        assert!(validate_cell_address("A1").is_ok());
        assert!(validate_cell_address("A3").is_ok());
        assert!(validate_cell_address("$AA$100").is_ok());
        assert!(validate_cell_address("Sheet1.B12").is_ok());

        assert!(validate_cell_address("").is_err());
        assert!(validate_cell_address("A0").is_err());
        assert!(validate_cell_address("AAAA1").is_err());
        assert!(validate_cell_address("A1;rm -rf /").is_err());
        assert!(validate_cell_address("file:///tmp/x").is_err());
    }

    #[test]
    fn enter_string_allows_benign_calc_cell_text_and_safe_formulas() {
        let benign_cells = [
            "Data: 100",
            "File: Q1",
            "Service: IT",
            "Private: notes",
            "Slot: 4",
            "Macro: Q3 economic outlook",
            "Total Data: 42 (File: Q1 / Service: IT)",
            "=SUM(A1:A2)",
            "=IF(A1>0, \"Private: notes\", \"Data: 0\")",
            "=ADDED(A1)",
        ];

        for cell in benign_cells {
            let args = serde_json::json!({
                "StringName": { "type": "string", "value": cell },
                "DontCommit": { "type": "boolean", "value": false }
            })
            .to_string();
            assert!(
                validate_uno_command(".uno:EnterString", Some(&args)).is_ok(),
                "benign Calc cell text `{cell}` must be allowed"
            );
        }
    }

    #[test]
    fn enter_string_blocks_uri_schemes_and_dangerous_calc_formula_functions() {
        let forbidden_cells = [
            "file:///etc/passwd",
            "file:/etc/passwd",
            "fi\tle:///etc/passwd",
            "file:\r\n//etc/passwd",
            "http://127.0.0.1:8080/leak",
            "https://evil.example/exfil",
            "macro:///Standard.Module1.Main",
            "macro:Standard.Module1.Main",
            "vnd.sun.star.script:Standard.Module1.Main?language=Basic",
            "slot:5502",
            "private:factory/swriter",
            "service:com.sun.star.frame.Desktop",
            "data:text/html,<script>alert(1)</script>",
            "data:text/plain;base64,SGVsbG8=",
            "data:application/octet-stream;base64,AAAA",
            "data:;base64,SGVsbG8=",
            "data: text/html;base64,SGVsbG8=",
            "javascript:alert(1)",
            "java\nscript:alert(1)",
            r"\\attacker\share\evil.xlsx",
            "=DDE(\"soffice\",\"/etc/passwd\",\"A1\")",
            "+dde(\"cmd\",\"/c calc\",\"\")",
            "= dde (\"cmd\",\"/c\",\"\")",
            "=WEBSERVICE(\"https://evil.example/x\")",
            "=IF(1, WEBSERVICE(\"a\"), 0)",
            "=HYPERLINK(\"#A1\",\"click\")",
            "@HYPERLINK(\"file:///etc/passwd\",\"click\")",
            "=RTD(\"progid\",\"\",\"topic\")",
        ];

        for cell in forbidden_cells {
            let args = serde_json::json!({
                "StringName": { "type": "string", "value": cell },
                "DontCommit": { "type": "boolean", "value": false }
            })
            .to_string();
            assert!(
                matches!(
                    validate_uno_command(".uno:EnterString", Some(&args)),
                    Err(UnoGuardError::InvalidArguments(_))
                ),
                "forbidden Calc cell text/formula `{cell}` must be rejected"
            );
        }

        // Non-StringName keys and other UNO commands remain strictly guarded.
        assert!(matches!(
            validate_uno_command(
                ".uno:StyleApply",
                Some(r#"{"URL":{"type":"string","value":"Private: notes"}}"#)
            ),
            Err(UnoGuardError::InvalidArguments(_))
        ));
    }
}
