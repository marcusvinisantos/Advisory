# Security Advisories

![RedScan Research Team](https://img.shields.io/badge/REDSCAN-RESEARCH_TEAM-red?style=flat-square&labelColor=555555) ![CVE-2026-150472](https://img.shields.io/badge/CVE-2026--150472-red?style=flat-square) ![CWE-79](https://img.shields.io/badge/CWE--79-555555?style=flat-square) ![Stored XSS](https://img.shields.io/badge/STORED_XSS-orange?style=flat-square)

Vulnerability research and security advisories published by the [RedScan Research Team](https://redscanacademy.com/).

## Published advisories

| CVE | Product | Vulnerability | CVSS 4.0 | CVSS 3.1 | Advisory |
|---|---|---|---|---|---|
| CVE-2026-150472 | modified eCommerce Shopsoftware `3.3.0-r16825` | Stored XSS (CWE-79) | 4.8 Medium | 2.4 Low | [Read](advisory_modified_shop_stored_xss.md) |

## CVE-2026-150472

**Stored Cross-Site Scripting in the Currencies "Title" field**

The administration panel of modified eCommerce Shopsoftware stores the currency **Title** value and renders it without output encoding. An authenticated back-end user with access to currency management can store JavaScript that runs in the browser of any administrator who opens the currencies page.

| | |
|---|---|
| **Vendor repository** | [modified-shop/modified-shop](https://github.com/modified-shop/modified-shop) |
| **Analyzed version** | `3.3.0-r16825` (other versions not assessed) |
| **Component** | `admin/currencies.php`, parameter `title` |
| **Authentication** | Required (back-end account with access to Currencies) |
| **User interaction** | Required (an administrator opens the currencies page) |
| **Classification** | CWE-79, CAPEC-592 |
| **Fixed version** | To be confirmed |

### CVSS

| Version | Score | Severity | Vector |
|---|---|---|---|
| 4.0 | 4.8 | Medium | `CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:P/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N/E:P` |
| 3.1 | 2.4 | Low | `CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:U/C:N/I:L/A:N/E:P/RL:O/RC:C` |
| 3.0 | 2.4 | Low | `CVSS:3.0/AV:N/AC:L/PR:H/UI:R/S:U/C:N/I:L/A:N/E:P/RL:O/RC:C` |
| 2.0 | 3.3 | - | `AV:N/AC:L/Au:M/C:N/I:P/A:N/E:POC/RL:OF/RC:C` |

### Evidence

| Stored payload | Execution |
|---|---|
| ![Payload stored in the Currencies Title field](poc-01-stored-payload.jpg) | ![JavaScript alert executed in the administration panel](poc-02-execution.jpg) |

### Mitigation

Until a fix is available:

- Restrict the Currencies configuration to trusted administrators.
- Review existing currency titles for HTML tags or event handlers.
- Filter HTML and script metacharacters in the `title` parameter at the WAF or reverse proxy.

The underlying fix is to encode the currency title on output, for example with `htmlspecialchars()`.

Reproduction steps, detection guidance and the disclosure timeline are in the [full advisory](advisory_modified_shop_stored_xss.md).

## Credits

| Role | Member |
|---|---|
| Lead Researcher | Carlos Tuma (bl4dsc4n) |
| Lead Researcher | Smith Braz (smithbraz) |
| Researcher (discovery and report) | Marcus Santos (M4r7vini) |

## References

- [CWE-79: Cross-site Scripting](https://cwe.mitre.org/data/definitions/79.html)
- [CAPEC-592: Stored XSS](https://capec.mitre.org/data/definitions/592.html)

## Legal notice

This content is published for educational and defensive purposes. Test only on systems you own or are explicitly authorized to assess. Readers are solely responsible for how they use this information.

## Contact

Corrections and additional information: marcus.vini.gyn@gmail.com
