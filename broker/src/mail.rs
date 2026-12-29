//! Mail over SMTP, for alerts ([`crate::alerts`]) and reports
//! ([`crate::report`]).
//!
//! - `SMTP_HOST`, `SMTP_PORT` (587), `SMTP_FROM`.
//! - `SMTP_TLS`: `starttls` (default) or `tls` (from the first byte, usually
//!   port 465). Both refuse a server without a valid certificate. `none` is
//!   for a relay inside the cluster, and refuses a password.
//! - `SMTP_USERNAME`, `SMTP_PASSWORD`: both or neither. Never logged.
//!   `SMTP_LOGIN=true` says that they should be there.
//!
//! Everyone gets a message of their own, so one address that is refused does
//! not keep it from the others.

use lettre::message::header::{HeaderName, HeaderValue};
use lettre::message::{Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};
use std::sync::OnceLock;
use std::time::Duration;

/// Also for the answer after the message, when many servers scan it.
const TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq)]
enum Security {
    StartTls,
    Tls,
    Unencrypted,
}

#[derive(Clone)]
pub(crate) struct Settings {
    host: String,
    port: u16,
    tls: Security,
    from: Mailbox,
    login: Option<(String, String)>,
}

/// One address, or an error that says which.
pub(crate) fn address(s: &str) -> Result<Mailbox, String> {
    s.trim()
        .parse()
        .map_err(|_| format!("{s:?} is not a mail address"))
}

impl Settings {
    /// `None` when mail is not set up.
    pub(crate) fn parse(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let get = |k: &str| {
            get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let Some(host) = get("SMTP_HOST") else {
            return Ok(None);
        };
        let port = match get("SMTP_PORT") {
            None => 587,
            Some(p) => p.parse().map_err(|_| "SMTP_PORT is not a port")?,
        };
        let tls = match get("SMTP_TLS").as_deref() {
            None | Some("starttls") => Security::StartTls,
            Some("tls") => Security::Tls,
            Some("none") => Security::Unencrypted,
            Some(_) => return Err("SMTP_TLS must be starttls, tls or none".into()),
        };
        let from = address(&get("SMTP_FROM").ok_or("SMTP_FROM is missing")?)?;
        let login = match (get("SMTP_USERNAME"), get("SMTP_PASSWORD")) {
            (Some(u), Some(p)) => Some((u, p)),
            (None, None) if get("SMTP_LOGIN").as_deref() == Some("true") => {
                return Err("the mail Secret, or its user name and password, is missing".into());
            }
            (None, None) => None,
            _ => {
                return Err("the mail Secret has a user name or a password, but not both".into());
            }
        };
        if tls == Security::Unencrypted && login.is_some() {
            return Err("SMTP_TLS=none would send the password unencrypted".into());
        }
        Ok(Some(Settings {
            host,
            port,
            tls,
            from,
            login,
        }))
    }

    fn transport(&self) -> Result<SmtpTransport, lettre::transport::smtp::Error> {
        let b = match self.tls {
            Security::StartTls => SmtpTransport::starttls_relay(&self.host)?,
            Security::Tls => SmtpTransport::relay(&self.host)?,
            Security::Unencrypted => SmtpTransport::builder_dangerous(&self.host),
        };
        let b = b.port(self.port).timeout(Some(TIMEOUT));
        Ok(match &self.login {
            Some((u, p)) => b.credentials(Credentials::new(u.clone(), p.clone())),
            None => b,
        }
        .build())
    }

    /// Blocks: a mail server can take its time. An error when nobody got it;
    /// otherwise who did not, and why.
    fn send_now(&self, to: &[Mailbox], m: &Mail) -> Result<Vec<String>, String> {
        let transport = self.transport().map_err(why)?;
        let mut failed = Vec::new();
        for (i, t) in to.iter().enumerate() {
            let Err(e) = transport.send(&self.message(t, m)?) else {
                continue;
            };
            // Not an answer: the rest would only wait for the same.
            let down = e.status().is_none();
            failed.push(format!("{}: {}", t.email, why(e)));
            if down {
                failed.extend(
                    to[i + 1..]
                        .iter()
                        .map(|t| format!("{}: not tried", t.email)),
                );
                break;
            }
        }
        if failed.len() == to.len() {
            // One is enough to see what is wrong.
            return Err(failed.swap_remove(0));
        }
        Ok(failed)
    }

    fn message(&self, to: &Mailbox, m: &Mail) -> Result<Message, String> {
        // The same when it is sent again, so a mail program can tell.
        let id = ring::digest::digest(&ring::digest::SHA256, m.id.as_bytes());
        let id: String = id.as_ref()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Message::builder()
            .from(self.from.clone())
            .to(to.clone())
            .subject(&m.subject)
            .message_id(Some(format!("<{id}@{}>", self.from.email.domain())))
            // So that no out-of-office reply comes back.
            .raw_header(HeaderValue::new(
                HeaderName::new_from_ascii_str("Auto-Submitted"),
                "auto-generated".to_string(),
            ))
            .multipart(MultiPart::alternative_plain_html(
                m.text.clone(),
                m.html.clone(),
            ))
            .map_err(|e| e.to_string())
    }
}

/// With the cause ("certificate expired"), which is behind the first line.
fn why(e: lettre::transport::smtp::Error) -> String {
    let mut s = e.to_string();
    let mut at = std::error::Error::source(&e);
    while let Some(e) = at {
        let e2 = e.to_string();
        if !s.contains(&e2) {
            s.push_str(&format!(": {e2}"));
        }
        at = e.source();
    }
    s
}

pub(crate) struct Mail {
    /// The same for the same content, whenever it is sent.
    pub id: String,
    pub subject: String,
    pub text: String,
    pub html: String,
}

fn settings() -> &'static Result<Option<Settings>, String> {
    static S: OnceLock<Result<Option<Settings>, String>> = OnceLock::new();
    S.get_or_init(|| Settings::parse(|k| std::env::var(k).ok()))
}

/// What is wrong with the settings, if anything.
pub(crate) fn mistake() -> Option<String> {
    match settings() {
        Ok(Some(_)) => None,
        Ok(None) => Some("no mail server is set".into()),
        Err(e) => Some(e.clone()),
    }
}

/// An error when nobody got it; otherwise who did not, and why.
pub(crate) async fn send(to: &[Mailbox], m: Mail) -> Result<Vec<String>, String> {
    let s = match settings() {
        Ok(Some(s)) => s.clone(),
        Ok(None) => return Err("no mail server is set".into()),
        Err(e) => return Err(e.clone()),
    };
    let to = to.to_vec();
    tokio::task::spawn_blocking(move || s.send_now(&to, &m))
        .await
        .map_err(|e| e.to_string())?
}

/// Titles hold names that come from images. On one line, in the order they
/// are written, and without anything a mail program makes a link of:
/// `://`, `@`, and a dot before a letter are taken apart.
pub(crate) fn tame(s: &str) -> String {
    const APART: char = '\u{200b}';
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => continue,
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
        let next = chars.peek().copied().unwrap_or(' ');
        if c == '@' || (c == ':' && next == '/') || (c == '.' && next.is_alphabetic()) {
            out.push(APART);
        }
    }
    out
}

pub(crate) fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A page around `body`, readable in a light and a dark mail program.
pub(crate) fn page(body: &str) -> String {
    format!(
        "<!doctype html><html><body style=\"font-family:-apple-system,'Segoe UI',Roboto,sans-serif;\
         font-size:14px;line-height:1.5;max-width:640px\">{body}</body></html>"
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    /// A mail server without TLS that takes `n` messages and returns what it
    /// was sent. It knows nobody whose address begins with "gone".
    pub(crate) fn stand_in(n: usize) -> (u16, std::thread::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || (0..n).map(|_| serve(l.accept().unwrap().0)).collect());
        (port, t)
    }

    fn serve(mut s: std::net::TcpStream) -> String {
        {
            let mut r = BufReader::new(s.try_clone().unwrap());
            let say = |s: &mut std::net::TcpStream, t: &str| write!(s, "{t}\r\n").unwrap();
            say(&mut s, "220 test");
            let (mut all, mut data) = (String::new(), false);
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 {
                    return all;
                }
                all.push_str(&line);
                if data {
                    if line == ".\r\n" {
                        data = false;
                        say(&mut s, "250 ok");
                    }
                    continue;
                }
                match line.get(..4).unwrap_or("") {
                    "EHLO" => say(&mut s, "250 test"),
                    "RCPT" if line.contains("<gone") => say(&mut s, "550 no such user"),
                    "DATA" => {
                        data = true;
                        say(&mut s, "354 go on");
                    }
                    "QUIT" => {
                        say(&mut s, "221 bye");
                        return all;
                    }
                    _ => say(&mut s, "250 ok"),
                }
            }
        }
    }

    pub(crate) fn plain(port: u16) -> Settings {
        with(&[
            ("SMTP_HOST", "127.0.0.1"),
            ("SMTP_PORT", &port.to_string()),
            ("SMTP_TLS", "none"),
            ("SMTP_FROM", "kguardian <kguardian@example.com>"),
        ])
        .unwrap()
        .unwrap()
    }

    fn with(v: &[(&str, &str)]) -> Result<Option<Settings>, String> {
        Settings::parse(|k| v.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string()))
    }

    fn mail() -> Mail {
        Mail {
            id: "x".into(),
            subject: "kguardian: grün".into(),
            text: "plain text".into(),
            html: page("<p>rich</p>"),
        }
    }

    #[test]
    fn a_password_never_goes_out_unencrypted_and_half_a_login_is_a_mistake() {
        let base = [("SMTP_HOST", "mail"), ("SMTP_FROM", "a@example.com")];
        let and = |more: &[(&str, &str)]| with(&[&base[..], more].concat());
        assert!(with(&[]).unwrap().is_none());
        let s = and(&[]).unwrap().unwrap();
        assert_eq!((s.port, s.tls), (587, Security::StartTls));
        assert!(and(&[("SMTP_USERNAME", "u"), ("SMTP_PASSWORD", "p")]).is_ok());
        assert!(and(&[("SMTP_USERNAME", "u")]).is_err());
        let login = [
            ("SMTP_USERNAME", "u"),
            ("SMTP_PASSWORD", "p"),
            ("SMTP_TLS", "none"),
        ];
        let e = and(&login).err().unwrap();
        assert!(e.contains("unencrypted"), "{e}");
        assert!(and(&[("SMTP_TLS", "ssl")]).is_err() && and(&[("SMTP_PORT", "x")]).is_err());
        assert!(with(&base[..1]).is_err());
    }

    #[test]
    fn a_mail_arrives_with_both_forms_and_its_addresses() {
        let (port, server) = stand_in(3);
        let to = [
            address("ann@example.com").unwrap(),
            address("gone@example.com").unwrap(),
            address("Bob <bob@example.com>").unwrap(),
        ];
        // One who is refused does not keep it from the others.
        let missed = plain(port).send_now(&to, &mail()).unwrap();
        assert!(missed.len() == 1 && missed[0].starts_with("gone@example.com: "));
        let got = server.join().unwrap();
        for want in [
            "RCPT TO:<ann@example.com>",
            "RCPT TO:<bob@example.com>",
            "Auto-Submitted: auto-generated",
            "plain text",
            "<p>rich</p>",
        ] {
            assert!(got.contains(want), "{want} in {got}");
        }
        // The same for the same mail, so a second copy can be told.
        let ids: std::collections::BTreeSet<_> = got
            .lines()
            .filter(|l| l.starts_with("Message-ID: <"))
            .collect();
        assert_eq!(ids.len(), 1, "{got}");
    }

    #[test]
    fn a_refusal_is_an_error_and_so_is_a_server_without_tls() {
        let (port, server) = stand_in(1);
        let to = [address("gone@example.com").unwrap()];
        let e = plain(port).send_now(&to, &mail()).unwrap_err();
        assert!(e.contains("no such user"), "{e}");
        server.join().unwrap();
        // Nothing of the message goes to a server that offers no encryption.
        let (port, server) = stand_in(1);
        let s = Settings {
            tls: Security::StartTls,
            ..plain(port)
        };
        assert!(s.send_now(&to, &mail()).is_err());
        let got = server.join().unwrap();
        assert!(!got.contains("example.com>"), "{got}");
    }

    #[test]
    fn names_from_images_make_no_links() {
        assert_eq!(tame("a\nb http://x"), "a b http:\u{200b}//x");
        assert_eq!(
            tame("WWW.evil.example/x a@b.c \u{202e}v1.2.3"),
            "WWW.\u{200b}evil.\u{200b}example/x a@\u{200b}b.\u{200b}c v1.2.3"
        );
        assert_eq!(
            html_escape("<a href=\"x\">&"),
            "&lt;a href=&quot;x&quot;&gt;&amp;"
        );
    }
}
