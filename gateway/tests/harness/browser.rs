// SPDX-License-Identifier: BSD-3-Clause

//! A browser, as far as the gateway's pages need one: it follows redirects,
//! keeps cookies by host, and presses buttons. It runs no script, and the
//! pages have none.

use std::collections::BTreeMap;

use reqwest::header::{HeaderMap, COOKIE, LOCATION, SET_COOKIE};
use url::Url;

use super::PUBLIC;

pub struct Browser {
    http: reqwest::Client,
    /// Where the gateway really is.
    at: String,
    pub cookies: BTreeMap<String, BTreeMap<String, String>>,
    /// The `Set-Cookie` lines of the last page and those before it.
    pub set: Vec<String>,
}

#[derive(Debug)]
pub struct Page {
    pub status: u16,
    pub text: String,
    pub headers: HeaderMap,
    /// Where it was found, after any redirects.
    pub url: String,
}

impl Page {
    /// The gateway's key a page shows.
    pub fn key(&self) -> String {
        let start = self.text.find("sk-zerg-").unwrap_or_else(|| {
            panic!("no key on the page: {}", self.text);
        });
        let key: String = self.text[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        assert!(key.len() > 40, "only the beginning of a key: {key}");
        key
    }

    /// The word the page's forms carry.
    pub fn form_word(&self) -> &str {
        let (_, rest) = self
            .text
            .split_once("name=\"form\" value=\"")
            .unwrap_or_else(|| panic!("no form on the page: {}", self.text));
        rest.split_once('"').unwrap().0
    }

    /// Whether it has a button that posts to `action`.
    pub fn has_button(&self, action: &str) -> bool {
        self.text.contains(&format!("action=\"{action}\""))
    }
}

impl Browser {
    pub fn new(at: &str) -> Browser {
        Browser {
            http: super::program::http(),
            at: at.to_string(),
            cookies: BTreeMap::new(),
            set: Vec::new(),
        }
    }

    pub async fn get(&mut self, url: &str) -> Page {
        self.go(url, None).await
    }

    pub async fn post(&mut self, path: &str, form: &[(&str, &str)]) -> Page {
        self.go(path, Some(form)).await
    }

    /// Presses the button of `page` that posts to `action`.
    pub async fn press(&mut self, page: &Page, action: &str) -> Page {
        assert!(page.has_button(action), "no {action} on {}", page.text);
        self.post(action, &[("form", page.form_word())]).await
    }

    /// Signs in as `person`, and gives the page that comes after.
    pub async fn sign_in(&mut self, person: &str) -> Page {
        self.sign_in_for("/", person).await
    }

    pub async fn sign_in_for(&mut self, next: &str, person: &str) -> Page {
        let people = self.get(&format!("/login?next={next}")).await;
        assert!(people.text.contains("Who are you?"), "{}", people.text);
        self.get(&format!("{}&person={person}", people.url)).await
    }

    async fn go(&mut self, url: &str, form: Option<&[(&str, &str)]>) -> Page {
        let mut url = Url::parse(PUBLIC).unwrap().join(url).unwrap();
        let mut form = form;
        for _ in 0..10 {
            let host = url.host_str().unwrap().to_string();
            let real = match url.as_str().strip_prefix(PUBLIC) {
                Some(path) => format!("{}{path}", self.at),
                None => url.to_string(),
            };
            let mut request = match form.take() {
                Some(form) => self.http.post(real).form(form),
                None => self.http.get(real),
            };
            if let Some(cookies) = self.cookies.get(&host).filter(|c| !c.is_empty()) {
                let line: Vec<String> = cookies.iter().map(|(n, v)| format!("{n}={v}")).collect();
                request = request.header(COOKIE, line.join("; "));
            }
            let answer = request.send().await.unwrap();
            let kept = self.cookies.entry(host).or_default();
            for line in answer.headers().get_all(SET_COOKIE) {
                let line = line.to_str().unwrap().to_string();
                let (name, value) = line.split(';').next().unwrap().split_once('=').unwrap();
                match line.contains("Max-Age=0") {
                    true => kept.remove(name),
                    false => kept.insert(name.to_string(), value.to_string()),
                };
                self.set.push(line);
            }
            if let Some(next) = answer.headers().get(LOCATION) {
                url = url.join(next.to_str().unwrap()).unwrap();
                continue;
            }
            return Page {
                status: answer.status().as_u16(),
                headers: answer.headers().clone(),
                url: url.to_string(),
                text: answer.text().await.unwrap(),
            };
        }
        panic!("redirected in a circle at {url}");
    }
}
