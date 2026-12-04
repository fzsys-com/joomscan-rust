
//! Output for joomscan-rust.

use crate::joomla_scan::JoomlaScanResult;
use serde::Serialize;

#[derive(Serialize)]
pub struct OutputResult {
    pub url: String,
    pub detected_version: Option<String>,
    pub joomla_detected: bool,
    pub vulnerabilities: Vec<crate::joomla_scan::Vulnerability>,
    pub modules: Vec<String>,
    pub templates: Vec<String>,
}

pub fn format_plain(r: &JoomlaScanResult) -> String {
    let mut lines = vec![];
    
    if r.joomla_detected {
        lines.push(format!("Joomla detected at: {}", r.url));
        if let Some(ref v) = r.detected_version {
            lines.push(format!("Version: {}", v));
        }
        
        if !r.vulnerabilities.is_empty() {
            lines.push(format!("Vulnerabilities: {}", r.vulnerabilities.len()));
            for vuln in &r.vulnerabilities {
                lines.push(format!("  [{}] {} — {} (fixed in {})", vuln.severity, vuln.cve, vuln.name, vuln.fixed_in));
            }
        } else {
            lines.push(String::from("No known vulnerabilities found"));
        }
        
        if !r.modules.is_empty() {
            lines.push(format!("Modules: {}", r.modules.join(", ")));
        }
        
        if !r.templates.is_empty() {
            lines.push(format!("Templates: {}", r.templates.join(", ")));
        }
    } else {
        lines.push(format!("Joomla NOT detected at: {}", r.url));
    }
    
    lines.join("\n")
}

pub fn format_json(r: &JoomlaScanResult) -> String {
    let out = OutputResult {
        url: r.url.clone(),
        detected_version: r.detected_version.clone(),
        joomla_detected: r.joomla_detected,
        vulnerabilities: r.vulnerabilities.clone(),
        modules: r.modules.clone(),
        templates: r.templates.clone(),
    };
    serde_json::to_string(&out).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_format_plain() {
        let r = JoomlaScanResult {
            url: "http://example.com".into(),
            detected_version: Some("3.9.1".into()),
            joomla_detected: true,
            vulnerabilities: vec![],
            modules: vec!["mod_menu".into()],
            templates: vec!["protostar".into()],
        };
        let s = format_plain(&r);
        assert!(s.contains("Joomla detected"));
        assert!(s.contains("3.9.1"));
    }
}
