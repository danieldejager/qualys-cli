//! Public AusCert bulletin RSS: download and parse.
//!
//! The feed needs no key and returns the latest items. Tests inject the
//! body and never call the live portal.

use super::db::Bulletin;
use std::time::Duration;

pub const MAX_BODY_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RssItem {
    pub title: String,
    pub link: String,
    pub guid: String,
    pub published_at: String,
    pub content: String,
}

pub fn fetch_rss(url: &str) -> Result<String, String> {
    if !(url.starts_with("https://")
        || url.starts_with("http://127.0.0.1")
        || url.starts_with("http://localhost"))
    {
        return Err(format!("refusing RSS URL '{url}': use https"));
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(60)))
        .user_agent(concat!("qualys-cli/", env!("CARGO_PKG_VERSION")))
        .build()
        .into();
    let mut resp = agent
        .get(url)
        .call()
        .map_err(|e| format!("RSS download failed: {e}"))?;
    let status = resp.status().as_u16();
    let body = resp
        .body_mut()
        .with_config()
        .limit(MAX_BODY_BYTES)
        .read_to_string()
        .map_err(|e| format!("RSS download failed: {e}"))?;
    if status != 200 {
        return Err(format!("RSS download failed: HTTP {status}"));
    }
    if body.trim().is_empty() {
        return Err("RSS download failed: empty body".into());
    }
    Ok(body)
}

pub fn parse_rss(xml: &str) -> Result<Vec<RssItem>, String> {
    let opts = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    };
    let doc = roxmltree::Document::parse_with_options(xml, opts)
        .map_err(|e| format!("could not parse the RSS feed: {e}"))?;
    let mut items = Vec::new();
    for node in doc.descendants().filter(|n| n.has_tag_name("item")) {
        let title = child_text(node, "title");
        let link = child_text(node, "link");
        let guid = child_text(node, "guid");
        let published = {
            let a = child_text(node, "pubDate");
            if a.is_empty() {
                child_text(node, "pubdate")
            } else {
                a
            }
        };
        let content = {
            let encoded = child_text(node, "encoded");
            if encoded.is_empty() {
                child_text(node, "description")
            } else {
                encoded
            }
        };
        items.push(RssItem {
            title,
            link,
            guid,
            published_at: published,
            content: unwrap_pre(&content),
        });
    }
    if items.is_empty() {
        return Err("RSS feed contained no items".into());
    }
    Ok(items)
}

pub fn item_to_bulletin(item: &RssItem) -> Result<Bulletin, String> {
    let guid = if !item.guid.is_empty() {
        item.guid.clone()
    } else if !item.link.is_empty() {
        item.link.clone()
    } else {
        return Err("RSS item is missing guid and link".into());
    };
    let bulletin_id = extract_bulletin_id(&guid)
        .or_else(|| extract_bulletin_id(&item.link))
        .or_else(|| extract_bulletin_id(&item.content))
        .ok_or_else(|| format!("could not find a bulletin id in {guid}"))?;
    let summary = parse_summary(&item.content);
    Ok(Bulletin {
        bulletin_id,
        title: item.title.clone(),
        link: item.link.clone(),
        published_at: item.published_at.clone(),
        product: summary.product,
        publisher: summary.publisher,
        operating_system: summary.operating_system,
        resolution: summary.resolution,
        cve_names: summary.cve_names,
        cvss_max: summary
            .cvss_max
            .or_else(|| parse_cvss_from_title(&item.title)),
        guid,
        raw_text: item.content.clone(),
    })
}

pub fn extract_bulletin_id(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i + 8 < bytes.len() {
        if value[i..].starts_with("ESB-") || value[i..].starts_with("ASB-") {
            let rest = &value[i..];
            let end = rest
                .char_indices()
                .find(|(_, ch)| !(ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '.'))
                .map(|(idx, _)| idx)
                .unwrap_or(rest.len());
            let candidate = rest[..end].trim_end_matches('/');
            if candidate.len() >= 12 {
                return Some(candidate.to_string());
            }
        }
        i += 1;
    }
    None
}

fn child_text(node: roxmltree::Node, name: &str) -> String {
    node.children()
        .find(|c| c.has_tag_name(name))
        .map(|c| {
            c.descendants()
                .filter(|d| d.is_text())
                .filter_map(|d| d.text())
                .collect::<String>()
                .trim()
                .to_string()
        })
        .unwrap_or_default()
}

fn unwrap_pre(content: &str) -> String {
    let trimmed = content.trim();
    let without_open = trimmed
        .strip_prefix("<pre>")
        .or_else(|| trimmed.strip_prefix("<PRE>"))
        .unwrap_or(trimmed);
    without_open
        .strip_suffix("</pre>")
        .or_else(|| without_open.strip_suffix("</PRE>"))
        .unwrap_or(without_open)
        .trim()
        .to_string()
}

#[derive(Default)]
struct SummaryFields {
    product: String,
    publisher: String,
    operating_system: String,
    resolution: String,
    cve_names: Vec<String>,
    cvss_max: Option<f64>,
}

fn parse_summary(text: &str) -> SummaryFields {
    let mut fields = SummaryFields::default();
    let mut collecting_cves = false;
    let mut cve_blob = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if collecting_cves {
            if is_summary_boundary(trimmed) {
                fields.cve_names = extract_cves(&cve_blob);
                collecting_cves = false;
            } else {
                cve_blob.push(' ');
                cve_blob.push_str(trimmed);
                continue;
            }
        }
        if let Some(value) = field_value(trimmed, "Product:") {
            fields.product = value;
        } else if let Some(value) = field_value(trimmed, "Publisher:") {
            fields.publisher = value;
        } else if let Some(value) = field_value(trimmed, "Operating System:") {
            fields.operating_system = value;
        } else if let Some(value) = field_value(trimmed, "Resolution:") {
            fields.resolution = value;
        } else if let Some(value) = field_value(trimmed, "CVE Names:") {
            collecting_cves = true;
            cve_blob = value;
        } else if fields.cvss_max.is_none() {
            fields.cvss_max = parse_cvss_max(trimmed);
        }
    }
    if collecting_cves {
        fields.cve_names = extract_cves(&cve_blob);
    }
    fields
}

fn field_value(line: &str, label: &str) -> Option<String> {
    line.strip_prefix(label)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn is_summary_boundary(line: &str) -> bool {
    line.is_empty()
        || line.starts_with("Original Bulletin:")
        || line.starts_with("Comment:")
        || line.starts_with("Product:")
        || line.starts_with("Publisher:")
        || line.starts_with("Operating System:")
        || line.starts_with("Resolution:")
        || line.starts_with('-')
}

fn extract_cves(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for token in text.split(|ch: char| ch.is_whitespace() || ch == ',' || ch == ';') {
        let token = token.trim().trim_end_matches('.');
        if token.starts_with("CVE-") && !found.iter().any(|existing| existing == token) {
            found.push(token.to_string());
        }
    }
    found
}

fn parse_cvss_max(line: &str) -> Option<f64> {
    let marker = "CVSS (Max):";
    let rest = line.strip_prefix(marker)?.trim();
    rest.split_whitespace().next()?.parse().ok()
}

fn parse_cvss_from_title(title: &str) -> Option<f64> {
    title.split_whitespace().rev().find_map(|part| {
        part.trim_matches(|c: char| !c.is_ascii_digit() && c != '.')
            .parse()
            .ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FEED: &str = r#"<?xml version="1.0"?>
<rss version="2.0"><channel>
<item>
  <title>ESB-2099.0001 Example product CVSS 9.1</title>
  <link>https://example.invalid/bulletins/ESB-2099.0001/</link>
  <guid>https://example.invalid/bulletins/ESB-2099.0001/</guid>
  <pubDate>Mon, 01 Dec 2026 00:00:00 GMT</pubDate>
  <description><![CDATA[<pre>
Product: Example
Publisher: Example
Operating System: Linux
Resolution: Patch
CVE Names: CVE-2099-0001
CVSS (Max): 9.1
</pre>]]></description>
</item>
</channel></rss>"#;

    #[test]
    fn parses_synthetic_feed() {
        let items = parse_rss(FEED).unwrap();
        assert_eq!(items.len(), 1);
        let b = item_to_bulletin(&items[0]).unwrap();
        assert_eq!(b.bulletin_id, "ESB-2099.0001");
        assert_eq!(b.cve_names, vec!["CVE-2099-0001"]);
        assert_eq!(b.product, "Example");
    }
}
