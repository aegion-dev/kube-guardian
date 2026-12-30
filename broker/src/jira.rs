//! Creates a Jira issue for a finding (`POST …/follow-ups/ticket` in
//! follow_ups.rs). kguardian only creates: what happens to the issue
//! afterwards is Jira's.
//!
//! - `JIRA_URL`, such as `https://example.atlassian.net`, and `JIRA_PROJECT`,
//!   the key of a project. Without them there is no button.
//! - `JIRA_TOKEN`; with `JIRA_USER` (the account's mail address) it is an API
//!   token of Jira Cloud, without it a personal access token of Data Center.
//! - `JIRA_ISSUE_TYPE` (`Task`) and `JIRA_LABELS`, separated by commas.
//!
//! Version 2 of the REST API, which both have and which takes plain text.

use serde_json::{json, Value};
use std::sync::OnceLock;
use tracing::{error, info, warn};

const MAX_SUMMARY: usize = 250;
const MAX_ANSWER: usize = 300;

#[derive(Clone)]
pub(crate) struct Jira {
    base: String,
    project: String,
    kind: String,
    labels: Vec<String>,
    user: Option<String>,
    token: String,
}

pub(crate) struct Issue {
    pub summary: String,
    pub lines: Vec<String>,
    /// To the workload in kguardian.
    pub link: Option<String>,
}

#[derive(Debug, PartialEq)]
pub(crate) enum Failed {
    /// Jira said no: there is no issue.
    Refused(String),
    /// There may be one.
    Unclear(String),
}

impl Jira {
    fn parse(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let get = |k: &str| {
            get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let Some(base) = get("JIRA_URL") else {
            return Ok(None);
        };
        let base = reqwest::Url::parse(&base)
            .ok()
            .filter(|u| matches!(u.scheme(), "https" | "http") && u.has_host())
            .filter(|u| u.username().is_empty() && u.password().is_none())
            .filter(|u| u.query().is_none() && u.fragment().is_none())
            .ok_or("JIRA_URL is not an http(s) address")?;
        if base.scheme() == "http" {
            warn!("JIRA_URL is plain http: the token is sent unencrypted");
        }
        Ok(Some(Jira {
            base: base.as_str().trim_end_matches('/').to_string(),
            project: get("JIRA_PROJECT").ok_or("JIRA_PROJECT is missing")?,
            kind: get("JIRA_ISSUE_TYPE").unwrap_or_else(|| "Task".into()),
            labels: get("JIRA_LABELS")
                .map(|l| l.split(',').map(|l| l.trim().to_string()).collect())
                .unwrap_or_default(),
            user: get("JIRA_USER"),
            token: get("JIRA_TOKEN").ok_or("the Jira Secret has no token")?,
        }))
    }

    fn body(&self, i: &Issue) -> Value {
        // Curly and square brackets are markup, and names come from images.
        let plain = |s: &str| {
            crate::mail::tame(s)
                .replace(['{', '['], "(")
                .replace(['}', ']'], ")")
        };
        let mut text: Vec<String> = i.lines.iter().map(|l| plain(l)).collect();
        text.extend(i.link.clone());
        let mut fields = json!({
            "project": { "key": self.project },
            "issuetype": { "name": self.kind },
            "summary": plain(&i.summary).chars().take(MAX_SUMMARY).collect::<String>(),
            "description": text.join("\n\n"),
        });
        if !self.labels.is_empty() {
            fields["labels"] = json!(self.labels);
        }
        json!({ "fields": fields })
    }

    /// The address of the new issue.
    pub(crate) async fn create(&self, i: &Issue) -> Result<String, Failed> {
        let unclear = |e: reqwest::Error| {
            let e = e.without_url();
            error!(error = ?e, "the request to Jira failed");
            if e.is_builder() {
                Failed::Refused(
                    "The settings for Jira have a mistake: see the Broker's log.".into(),
                )
            } else if e.is_connect() {
                Failed::Refused("Jira could not be reached: see the Broker's log.".into())
            } else {
                Failed::Unclear("Jira did not answer in time.".into())
            }
        };
        let http = crate::alerts::client().map_err(unclear)?;
        let req = http
            .post(format!("{}/rest/api/2/issue", self.base))
            .json(&self.body(i));
        let req = match &self.user {
            Some(u) => req.basic_auth(u, Some(&self.token)),
            None => req.bearer_auth(&self.token),
        };
        let res = req.send().await.map_err(unclear)?;
        let status = res.status();
        let answer = res.text().await.unwrap_or_default();
        let answer: Value = serde_json::from_str(&answer).unwrap_or(Value::Null);
        if status.is_success() {
            let key = answer["key"].as_str().filter(|k| {
                k.len() <= 100
                    && k.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            });
            return match key {
                Some(k) => Ok(format!("{}/browse/{k}", self.base)),
                None => Err(Failed::Unclear(
                    "Jira answered without an issue key.".into(),
                )),
            };
        }
        warn!(status = status.as_u16(), "Jira did not create an issue");
        if status.is_server_error() {
            return Err(Failed::Unclear(format!(
                "Jira answered {}.",
                status.as_u16()
            )));
        }
        Err(Failed::Refused(match status.as_u16() {
            401 | 403 => {
                "Jira refused kguardian's token, or its account may not create issues there.".into()
            }
            300..=399 => "Jira sent kguardian elsewhere: check the address in the settings.".into(),
            s => {
                let said = answer["errorMessages"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .chain(
                        answer["errors"]
                            .as_object()
                            .into_iter()
                            .flat_map(|o| o.values()),
                    )
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" ");
                let said: String = crate::mail::tame(&said).chars().take(MAX_ANSWER).collect();
                format!("Jira answered {s}. {said}").trim_end().to_string()
            }
        }))
    }
}

/// `None` when it is not set up, or with a mistake (which is logged).
pub(crate) fn get() -> Option<&'static Jira> {
    static J: OnceLock<Option<Jira>> = OnceLock::new();
    J.get_or_init(|| match Jira::parse(|k| std::env::var(k).ok()) {
        Ok(j) => {
            if let Some(j) = &j {
                info!(project = %j.project, "tickets can be created in Jira");
            }
            j
        }
        Err(e) => {
            error!(error = %e, "tickets are off: bad configuration");
            None
        }
    })
    .as_ref()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// A Jira that gives one answer and returns what it was asked. No answer:
    /// it hangs up.
    pub(crate) fn stand_in(
        status: &'static str,
        body: &'static str,
    ) -> (Jira, std::thread::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let (mut all, mut buf) = (Vec::new(), [0u8; 4096]);
            loop {
                let n = s.read(&mut buf).unwrap();
                all.extend(&buf[..n]);
                let text = String::from_utf8_lossy(&all).to_string();
                let want = text.split_once("\r\n\r\n").map(|(head, got)| {
                    let len = head
                        .lines()
                        .find_map(|l| {
                            l.to_lowercase()
                                .strip_prefix("content-length: ")?
                                .parse()
                                .ok()
                        })
                        .unwrap_or(0usize);
                    got.len() >= len
                });
                if n == 0 || want == Some(true) {
                    if !status.is_empty() {
                        write!(s, "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).unwrap();
                    }
                    return text;
                }
            }
        });
        let j = with(&[
            ("JIRA_URL", &base),
            ("JIRA_PROJECT", "SEC"),
            ("JIRA_TOKEN", "tok"),
        ]);
        (j.unwrap().unwrap(), t)
    }

    fn with(v: &[(&str, &str)]) -> Result<Option<Jira>, String> {
        Jira::parse(|k| v.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string()))
    }

    fn issue() -> Issue {
        Issue {
            summary: "shop/web: runs [x|http://bad.example]".into(),
            lines: vec!["Reads {noformat} a\nb".into()],
            link: Some("https://ui.example/#/workload?name=web".into()),
        }
    }

    #[test]
    fn half_a_setting_is_a_mistake() {
        assert!(with(&[]).unwrap().is_none());
        let ok = [
            ("JIRA_URL", "https://x.atlassian.net/"),
            ("JIRA_PROJECT", "SEC"),
            ("JIRA_TOKEN", "t"),
        ];
        assert_eq!(with(&ok).unwrap().unwrap().base, "https://x.atlassian.net");
        assert!(with(&ok[..1]).is_err() && with(&ok[..2]).is_err());
        for bad in [
            "x.atlassian.net",
            "https://a:b@x.net",
            "https://x.net/?a=1",
            "ftp://x",
        ] {
            assert!(with(&[("JIRA_URL", bad), ok[1], ok[2]]).is_err(), "{bad}");
        }
    }

    #[actix_web::test]
    async fn an_issue_is_created_as_plain_text_with_either_kind_of_token() {
        let (j, t) = stand_in("201 Created", r#"{"id":"1","key":"SEC-7"}"#);
        let url = j.create(&issue()).await.unwrap();
        assert_eq!(url, format!("{}/browse/SEC-7", j.base));
        let got = t.join().unwrap();
        assert!(got.starts_with("POST /rest/api/2/issue HTTP/1.1"), "{got}");
        assert!(got.to_lowercase().contains("authorization: bearer tok"));
        let v: Value = serde_json::from_str(got.split_once("\r\n\r\n").unwrap().1).unwrap();
        let f = &v["fields"];
        assert_eq!(f["project"]["key"], "SEC");
        assert_eq!(f["issuetype"]["name"], "Task");
        assert_eq!(
            f["summary"],
            "shop/web: runs (x|http:\u{200b}//bad.\u{200b}example)"
        );
        assert_eq!(
            f["description"],
            "Reads (noformat) a b\n\nhttps://ui.example/#/workload?name=web"
        );
        assert!(f.get("labels").is_none());

        let (j, t) = stand_in("201 Created", r#"{"key":"SEC-8"}"#);
        let j = Jira {
            user: Some("ann@example.com".into()),
            labels: vec!["kguardian".into()],
            ..j
        };
        j.create(&issue()).await.unwrap();
        let got = t.join().unwrap();
        assert!(got.to_lowercase().contains("authorization: basic "));
        assert!(got.contains(r#""labels":["kguardian"]"#));
    }

    #[actix_web::test]
    async fn a_no_is_told_from_not_knowing() {
        let refused = |r: Result<String, Failed>| match r {
            Err(Failed::Refused(s)) => s,
            r => panic!("{r:?}"),
        };
        let (j, _t) = stand_in(
            "400 Bad Request",
            r#"{"errorMessages":[],"errors":{"issuetype":"Specify a valid issue type"}}"#,
        );
        let s = refused(j.create(&issue()).await);
        assert_eq!(s, "Jira answered 400. Specify a valid issue type");
        let (j, _t) = stand_in("401 Unauthorized", "tok");
        assert!(refused(j.create(&issue()).await).contains("refused kguardian's token"));
        let (j, _t) = stand_in("302 Found\r\nlocation: http://127.0.0.1:1/", "");
        assert!(refused(j.create(&issue()).await).contains("elsewhere"));
        let gone = Jira {
            base: "http://127.0.0.1:1".into(),
            ..j
        };
        assert!(refused(gone.create(&issue()).await).contains("not be reached"));
        for (status, body) in [
            ("502 Bad Gateway", ""),
            ("", ""),
            ("201 Created", r#"{"key":"../x"}"#),
            ("201 Created", "<html>"),
        ] {
            let (j, _t) = stand_in(status, body);
            let r = j.create(&issue()).await;
            assert!(matches!(r, Err(Failed::Unclear(_))), "{status}: {r:?}");
        }
    }
}
