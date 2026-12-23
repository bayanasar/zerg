// SPDX-License-Identifier: BSD-3-Clause

//! The page at the portal's own name: where the services are, and how a
//! computer comes to trust the install's certificates. It is served without
//! https too, since a computer that does not trust them yet cannot have it
//! otherwise.

use crate::answers::Answers;
use crate::manifest::{Login, Manifest, Page};
use crate::render::{routes, sites};

pub fn start_page(m: &Manifest, a: &Answers) -> String {
    let listed = |host: &str, page: &Page, who: &str| {
        format!(
            "<li><a href=\"{}\">{}</a><span>{}{who}</span></li>\n",
            text(&a.public_url(host)),
            text(&page.title),
            text(&page.about),
        )
    };
    let services: String = routes(m, a)
        .filter_map(|(_, r)| {
            let who = match r.login {
                Login::ForwardAuth => " Administrators only.",
                Login::Oidc | Login::Own => "",
            };
            Some(listed(&r.host, r.page.as_ref()?, who))
        })
        .chain(sites(m, a).filter_map(|s| Some(listed(&s.host, s.page.as_ref()?, ""))))
        .collect();
    let page = match m.own_authority(a) {
        Some(_) => without_marks(PAGE),
        None => without_certificate(PAGE),
    };
    page.replace("{{services}}", services.trim_end())
        .replace("{{start}}", &text(&a.start_url()))
        // Last: it is the one a person typed.
        .replace(
            "{{organisation}}",
            &text(a.organisation.as_deref().unwrap_or("Zerg")),
        )
}

const PAGE: &str = include_str!("start_page.html");
/// Around the part on the certificate to trust, each on a line of its own.
const CERTIFICATE: [&str; 2] = ["{{#certificate}}\n", "{{/certificate}}\n"];

fn without_marks(page: &str) -> String {
    CERTIFICATE
        .iter()
        .fold(page.to_string(), |p, mark| p.replacen(mark, "", 1))
}

/// The page of an install whose certificates every computer trusts already.
fn without_certificate(page: &str) -> String {
    let [begins, ends] = CERTIFICATE;
    let (before, rest) = page.split_once(begins).expect("the page has the mark");
    let (_, after) = rest.split_once(ends).expect("the page has the mark");
    format!("{before}{after}")
}

/// `s` as it is written in HTML.
fn text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '"' => out += "&quot;",
            '\'' => out += "&#39;",
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::answers::Provider;

    #[test]
    fn it_leads_to_the_services_the_answers_keep() {
        let m = Manifest::base();
        let mut a = Answers::default();
        let page = start_page(&m, &a);
        assert!(page.contains("<a href=\"https://wiki.zerg.internal\">Wiki</a>"));
        assert!(page.contains("http://zerg.internal/ca.crt"), "{page}");
        assert!(!page.contains("https://gateway."));
        assert!(!page.contains("{{"), "{page}");
        assert!(page.contains("your administrator has"));
        a.model_provider = Provider::Kimi;
        a.entry.https_port = 8443;
        a.entry.http_port = 8080;
        let page = start_page(&m, &a);
        assert!(page.contains("<a href=\"https://gateway.zerg.internal:8443\">"));
        assert!(page.contains("http://zerg.internal:8080/ca.crt"));
    }

    #[test]
    fn a_name_is_text_and_not_markup() {
        let a = Answers {
            organisation: Some("<b>Müller & 'Söhne'</b> {{start}}".into()),
            ..Answers::default()
        };
        let page = start_page(&Manifest::base(), &a);
        assert!(!page.contains("<b>"));
        assert!(page.contains("&lt;b&gt;Müller &amp; &#39;Söhne&#39;&lt;/b&gt; {{start}}"));
    }

    #[test]
    fn it_has_no_certificate_to_give_where_every_computer_trusts_the_entrys() {
        let m = Manifest::from_yaml(crate::fake::SMALL).unwrap();
        let page = start_page(&m, &Answers::default());
        assert!(page.contains("https://page.zerg.internal"), "{page}");
        assert!(!page.contains("ca.crt") && !page.contains("{{"), "{page}");
    }
}
