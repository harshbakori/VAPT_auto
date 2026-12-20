# VAPT Auto Report

- **Generated (UTC):** {{generated_at}}
- **Target URL:** {{target_url}}
- **Host:** {{target_host}}
- **Profile:** {{profile}}
- **Status:** {{status}}
- **Output Directory:** `{{output_dir}}`

> **Scope & Authorization Notice**  
> This report was generated for an authorized VAPT workflow only. Automated results require manual validation and may contain false positives/negatives.

## 1. Tool Inventory

{{tool_inventory}}

## 2. Executive Summary (Automated)

This is an automated first-pass VAPT scan. Review raw evidence in the `raw/` folder and manually validate all findings before reporting.

### Open Ports / Services (parsed from Nmap)
{{open_ports}}

### Nuclei Findings (parsed)
{{nuclei_hits}}

## 3. Execution Details

### 3.1 Recon
{{recon_steps}}

### 3.2 Network Scan
{{network_steps}}

### 3.3 Web Scan
{{web_steps}}

### 3.4 Vulnerability Scan
{{vuln_steps}}

## 4. Evidence Previews

### WhatWeb (preview)
```text
{{whatweb_preview}}
```

### Nmap (preview)
```text
{{nmap_preview}}
```

### Nikto (preview)
```text
{{nikto_preview}}
```

### Nuclei (preview)
```text
{{nuclei_preview}}
```

## 5. Errors / Warnings

{{errors}}

## 6. Notes & Next Manual Steps

{{notes}}

**Recommended manual follow-up (authorized targets only):**
- Validate exposed services and versions from Nmap manually
- Review Nikto/Nuclei findings for false positives and exploitability
- Test authentication, authorization/IDOR, business logic, and file upload flows manually
- Confirm TLS/cookie/security-header issues in browser/proxy
- Use Burp Suite/ZAP for authenticated and logic-focused testing
