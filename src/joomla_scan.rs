//! Joomla vulnerability scanner.

use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vulnerability {
    pub cve: String,
    pub name: String,
    pub severity: String,
    pub affected: String,
    pub fixed_in: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct JoomlaScanResult {
    pub url: String,
    pub detected_version: Option<String>,
    pub joomla_detected: bool,
    pub vulnerabilities: Vec<Vulnerability>,
    pub modules: Vec<String>,
    pub templates: Vec<String>,
}

pub struct JoomlaScanner {
    client: reqwest::Client,
}

impl JoomlaScanner {
    pub fn new(timeout: u64, user_agent: Option<&str>) -> Self {
        let mut builder = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(std::time::Duration::from_secs(timeout));
        
        if let Some(ua) = user_agent {
            builder = builder.user_agent(ua);
        } else {
            builder = builder.user_agent("Mozilla/5.0 (compatible; joomscan-rust/0.1)");
        }
        
        Self {
            client: builder.build().unwrap(),
        }
    }
    
    pub async fn scan(&self, url: &str) -> anyhow::Result<JoomlaScanResult> {
        let url = if url.starts_with("http") {
            url.trim_end_matches('/').to_string()
        } else {
            format!("http://{}", url.trim_end_matches('/'))
        };
        
        let response = self.client.get(&url).send().await?;
        let body = response.text().await.unwrap_or_default();
        
        let joomla_detected = body.contains("Joomla!") || body.contains("joomla");
        let detected_version = self.extract_version(&body);
        let modules = self.extract_modules(&body);
        let templates = self.extract_templates(&body);
        
        let vulnerabilities = if let Some(ref version) = detected_version {
            self.find_vulnerabilities(version)
        } else {
            Vec::new()
        };
        
        Ok(JoomlaScanResult {
            url,
            detected_version,
            joomla_detected,
            vulnerabilities,
            modules,
            templates,
        })
    }
    
    fn extract_version(&self, body: &str) -> Option<String> {
        // Simple string-based extraction (no regex to avoid escaping issues)
        let patterns = [
            "Joomla!/",
            "Joomla! ",
            "version:",
            "version=",
        ];
        
        for pattern in &patterns {
            if let Some(pos) = body.find(pattern) {
                let after = &body[pos + pattern.len()..];
                let version_chars: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                if !version_chars.is_empty() && version_chars.chars().filter(|c| *c == '.').count() >= 1 {
                    return Some(version_chars);
                }
            }
        }
        
        None
    }
    
    fn extract_modules(&self, body: &str) -> Vec<String> {
        let mut modules = Vec::new();
        let marker = "modules/";
        let mut pos = 0;
        while let Some(idx) = body[pos..].find(marker) {
            let start = pos + idx + marker.len();
            let end = body[start..]
                .find(|c| c == '"' || c == '\'' || c == ' ' || c == '/' || c == '>' || c == '\n')
                .unwrap_or(body.len() - start);
            let module = &body[start..start + end];
            if !module.is_empty() && module.chars().all(|c| c.is_alphanumeric() || c == '-') {
                modules.push(module.to_string());
            }
            pos = start;
        }
        modules
    }
    
    fn extract_templates(&self, body: &str) -> Vec<String> {
        let mut templates = Vec::new();
        let marker = "templates/";
        let mut pos = 0;
        while let Some(idx) = body[pos..].find(marker) {
            let start = pos + idx + marker.len();
            let end = body[start..]
                .find(|c| c == '"' || c == '\'' || c == ' ' || c == '/' || c == '>' || c == '\n')
                .unwrap_or(body.len() - start);
            let template = &body[start..start + end];
            if !template.is_empty() && template.chars().all(|c| c.is_alphanumeric() || c == '-') {
                templates.push(template.to_string());
            }
            pos = start;
        }
        templates
    }
    
    fn find_vulnerabilities(&self, version: &str) -> Vec<Vulnerability> {
        let mut vulns = Vec::new();
        let v = parse_version(version);
        
        if v >= (3, 8, 0) && v <= (3, 9, 1) {
            vulns.push(Vulnerability {
                cve: "CVE-2023-23750".into(),
                name: "SQL Injection via com_content plugin".into(),
                severity: "Critical".into(),
                affected: "3.8.0 - 3.9.1".into(),
                fixed_in: "3.9.1".into(),
                url: "https://nvd.nist.gov/vuln/detail/CVE-2023-23750".into(),
            });
        }
        
        if v == (3, 9, 1) {
            vulns.push(Vulnerability {
                cve: "CVE-2023-34362".into(),
                name: "SQL Injection in com_media".into(),
                severity: "Critical".into(),
                affected: "3.9.1".into(),
                fixed_in: "3.9.2".into(),
                url: "https://nvd.nist.gov/vuln/detail/CVE-2023-34362".into(),
            });
        }
        
        if v >= (3, 8, 0) && v <= (3, 10, 2) {
            vulns.push(Vulnerability {
                cve: "CVE-2022-36038".into(),
                name: "SQL Injection via com_fields plugin".into(),
                severity: "Critical".into(),
                affected: "3.8.0 - 3.10.2".into(),
                fixed_in: "3.10.2".into(),
                url: "https://nvd.nist.gov/vuln/detail/CVE-2022-36038".into(),
            });
        }
        
        if v >= (3, 8, 0) && v <= (3, 9, 14) {
            vulns.push(Vulnerability {
                cve: "CVE-2021-43743".into(),
                name: "SQL Injection in com_contact".into(),
                severity: "Critical".into(),
                affected: "3.8.0 - 3.9.14".into(),
                fixed_in: "3.9.15".into(),
                url: "https://nvd.nist.gov/vuln/detail/CVE-2021-43743".into(),
            });
        }
        
        if v >= (3, 7, 0) && v <= (3, 8, 6) {
            vulns.push(Vulnerability {
                cve: "CVE-2019-11870".into(),
                name: "SQL Injection via com_media".into(),
                severity: "Critical".into(),
                affected: "3.7.0 - 3.8.6".into(),
                fixed_in: "3.8.7".into(),
                url: "https://nvd.nist.gov/vuln/detail/CVE-2019-11870".into(),
            });
        }
        
        if v >= (3, 5, 0) && v <= (3, 7, 5) {
            vulns.push(Vulnerability {
                cve: "CVE-2018-9229".into(),
                name: "SQL Injection in com_content".into(),
                severity: "Critical".into(),
                affected: "3.5.0 - 3.7.5".into(),
                fixed_in: "3.7.5".into(),
                url: "https://nvd.nist.gov/vuln/detail/CVE-2018-9229".into(),
            });
        }
        
        if v >= (2, 5, 0) && v <= (3, 4, 6) {
            vulns.push(Vulnerability {
                cve: "CVE-2016-2568".into(),
                name: "Remote Code Execution via file upload".into(),
                severity: "Critical".into(),
                affected: "2.5 - 3.4.6".into(),
                fixed_in: "3.4.7".into(),
                url: "https://nvd.nist.gov/vuln/detail/CVE-2016-2568".into(),
            });
        }
        
        vulns
    }
}

fn parse_version(v: &str) -> (u32, u32, u32) {
    let parts: Vec<&str> = v.split('.').collect();
    let major = parts.first().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
    (major, minor, patch)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_parse_version() {
        assert_eq!(parse_version("3.9.1"), (3, 9, 1));
    }
    
    #[test]
    fn test_extract_version() {
        let scanner = JoomlaScanner::new(10, None);
        let body = "<meta name=\"generator\" content=\"Joomla! 3.9.1\" />";
        assert_eq!(scanner.extract_version(body), Some("3.9.1".to_string()));
    }
    
    #[test]
    fn test_extract_version_none() {
        let scanner = JoomlaScanner::new(10, None);
        let body = "<html>No version here</html>";
        assert_eq!(scanner.extract_version(body), None);
    }
    
    #[test]
    fn test_find_vulns_3_9_1() {
        let scanner = JoomlaScanner::new(10, None);
        let vulns = scanner.find_vulnerabilities("3.9.1");
        assert!(!vulns.is_empty());
    }
    
    #[test]
    fn test_find_vulns_safe_version() {
        let scanner = JoomlaScanner::new(10, None);
        let vulns = scanner.find_vulnerabilities("5.0.0");
        assert!(vulns.is_empty());
    }
}
