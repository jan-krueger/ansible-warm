use std::io::Write;
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Error,
    Info,
    Debug,
}

static LEVEL: OnceLock<Level> = OnceLock::new();

pub fn init_from_env() {
    let level = match std::env::var("ANSIBLE_WARM_HUB_LOG").as_deref() {
        Ok("debug") => Level::Debug,
        Ok("info") => Level::Info,
        _ => Level::Error,
    };
    let _ = LEVEL.set(level);
}

pub fn enabled(level: Level) -> bool {
    level <= *LEVEL.get().unwrap_or(&Level::Error)
}

pub fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

#[doc(hidden)]
pub fn emit(level: Level, args: std::fmt::Arguments<'_>) {
    if enabled(level) {
        let _ = writeln!(
            std::io::stderr().lock(),
            "ansible-warm-hub[{}] {level:?}: {}",
            std::process::id(),
            one_line(&args.to_string())
        );
    }
}

#[macro_export]
macro_rules! log_error { ($($arg:tt)*) => { $crate::log::emit($crate::log::Level::Error, format_args!($($arg)*)) }; }
#[macro_export]
macro_rules! log_info { ($($arg:tt)*) => { $crate::log::emit($crate::log::Level::Info, format_args!($($arg)*)) }; }
#[macro_export]
macro_rules! log_debug { ($($arg:tt)*) => { $crate::log::emit($crate::log::Level::Debug, format_args!($($arg)*)) }; }

#[cfg(test)]
mod tests {
    use super::one_line;

    #[test]
    fn control_and_direction_characters_are_shown_escaped() {
        assert_eq!(
            one_line("plain text, /usr/bin/python3"),
            "plain text, /usr/bin/python3"
        );
        assert_eq!(
            one_line("a\nError: forged\u{1b}[2J\r\u{202e}x\u{85}"),
            "a\\nError: forged\\u{1b}[2J\\r\\u{202e}x\\u{85}"
        );
    }
}
