package com.sme.cyberrisk.service.scanner;

import com.sme.cyberrisk.model.Finding;
import com.sme.cyberrisk.model.FindingCategory;
import com.sme.cyberrisk.model.Severity;
import org.springframework.stereotype.Component;

import javax.naming.NamingEnumeration;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import java.util.*;

@Component
public class DnsEmailAuditor {

    public record EmailReport(String spfRecord, String dmarcRecord, boolean spoofable, List<Finding> findings) {}

    public EmailReport auditDomain(String domain) {
        List<Finding> findings = new ArrayList<>();
        String spf = null;
        String dmarc = null;
        boolean spoofable = true;

        if (domain == null || domain.isBlank()) {
            return new EmailReport("N/A", "N/A", false, findings);
        }

        // Clean domain (strip protocols, paths, ports, and whitespace)
        String cleanDomain = domain.trim().toLowerCase();
        if (cleanDomain.startsWith("http://")) cleanDomain = cleanDomain.substring(7);
        if (cleanDomain.startsWith("https://")) cleanDomain = cleanDomain.substring(8);
        int slashIdx = cleanDomain.indexOf('/');
        if (slashIdx != -1) cleanDomain = cleanDomain.substring(0, slashIdx);
        int colonIdx = cleanDomain.indexOf(':');
        if (colonIdx != -1) cleanDomain = cleanDomain.substring(0, colonIdx);

        // Skip pure IP addresses and localhost
        if (cleanDomain.matches("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$") || cleanDomain.contains("localhost")) {
            return new EmailReport("N/A (IP Address)", "N/A (IP Address)", false, findings);
        }

        // Calculate organizational/root domain (e.g. www.agratas.com -> agratas.com)
        String rootDomain = extractRootDomain(cleanDomain);

        // 1. Check SPF record (query target domain, fallback to root domain)
        spf = queryTxtRecord(cleanDomain, "v=spf1");
        if (spf == null && !cleanDomain.equals(rootDomain)) {
            spf = queryTxtRecord(rootDomain, "v=spf1");
        }

        // 2. Check DMARC record (query _dmarc.target, fallback to _dmarc.rootDomain per RFC 7489)
        dmarc = queryTxtRecord("_dmarc." + cleanDomain, "v=DMARC1");
        if (dmarc == null && !cleanDomain.equals(rootDomain)) {
            dmarc = queryTxtRecord("_dmarc." + rootDomain, "v=DMARC1");
        }

        // Evaluate SPF
        if (spf == null) {
            findings.add(new Finding(
                FindingCategory.EMAIL_SECURITY,
                Severity.HIGH,
                "Missing SPF (Sender Policy Framework) Record",
                "The domain " + cleanDomain + " has no SPF record published in DNS. Any malicious party can send emails masquerading as your company to commit wire fraud or impersonate management.",
                "Add a DNS TXT record to " + cleanDomain + ": 'v=spf1 include:_spf.google.com ~all' (customize with your actual mail provider).",
                "15 mins"
            ));
        } else if (spf.contains("+all")) {
            findings.add(new Finding(
                FindingCategory.EMAIL_SECURITY,
                Severity.CRITICAL,
                "Insecure SPF Record (+all Allows Any Mail Server)",
                "Your SPF record uses '+all', which explicitly authorizes every IP on the entire internet to send legitimate emails from @" + cleanDomain + "!",
                "Change '+all' to '~all' (softfail) or '-all' (hardfail) immediately.",
                "5 mins"
            ));
        }

        // Evaluate DMARC
        if (dmarc == null) {
            findings.add(new Finding(
                FindingCategory.EMAIL_SECURITY,
                Severity.CRITICAL,
                "Missing DMARC Record (High Phishing / BEC Risk)",
                "DMARC is the industry standard defense against Business Email Compromise (BEC). Without DMARC, major email providers (Google, Microsoft 365, Yahoo) will not reject forged emails using your brand name.",
                "Publish a DNS TXT record at _dmarc." + rootDomain + " with content: 'v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@" + rootDomain + ";'",
                "15 mins"
            ));
            spoofable = true;
        } else {
            String dmarcLower = dmarc.toLowerCase();
            if (dmarcLower.contains("p=none")) {
                findings.add(new Finding(
                    FindingCategory.EMAIL_SECURITY,
                    Severity.MEDIUM,
                    "DMARC Policy Set to 'p=none' (Monitoring Only)",
                    "Your DMARC record is in reporting mode only. Forged emails impersonating your domain will still land in customer or vendor inboxes.",
                    "Progressively upgrade policy from 'p=none' to 'p=quarantine' and ultimately 'p=reject'.",
                    "20 mins"
                ));
                spoofable = true;
            } else if (dmarcLower.contains("p=reject") || dmarcLower.contains("p=quarantine")) {
                findings.add(new Finding(
                    FindingCategory.EMAIL_SECURITY,
                    Severity.INFO,
                    "DMARC Strict Enforcement Active",
                    "DMARC is properly enforcing quarantine/rejection of spoofed emails. Excellent phishing protection for this domain (" + dmarc + ").",
                    "Regularly monitor DMARC XML reports to confirm legitimate vendor emails are aligned.",
                    "5 mins"
                ));
                spoofable = false;
            }
        }

        return new EmailReport(
            spf != null ? spf : "Not Configured",
            dmarc != null ? dmarc : "Not Configured",
            spoofable,
            findings
        );
    }

    /**
     * Resilient TXT lookup querying system default DNS first (what nslookup uses),
     * followed by Cloudflare (1.1.1.1) and Google (8.8.8.8) fallbacks.
     */
    private String queryTxtRecord(String fqdn, String recordPrefix) {
        // null = use host OS default DNS (e.g. Wi-Fi router / DHCP DNS server), then public DNS fallbacks
        String[] dnsProviders = new String[]{ null, "dns://1.1.1.1", "dns://8.8.8.8" };

        for (String dnsProvider : dnsProviders) {
            try {
                Hashtable<String, String> env = new Hashtable<>();
                env.put("java.naming.factory.initial", "com.sun.jndi.dns.DnsContextFactory");
                if (dnsProvider != null) {
                    env.put("java.naming.provider.url", dnsProvider);
                }
                env.put("com.sun.jndi.dns.timeout.initial", "2500");
                env.put("com.sun.jndi.dns.timeout.retries", "1");

                DirContext ictx = new InitialDirContext(env);
                Attributes attrs = ictx.getAttributes(fqdn, new String[]{"TXT"});
                if (attrs != null) {
                    Attribute txt = attrs.get("TXT");
                    if (txt != null) {
                        NamingEnumeration<?> e = txt.getAll();
                        while (e.hasMore()) {
                            String val = e.next().toString().replace("\"", "").trim();
                            if (val.toLowerCase().startsWith(recordPrefix.toLowerCase()) ||
                                val.toLowerCase().contains(recordPrefix.toLowerCase())) {
                                return val;
                            }
                        }
                    }
                }
            } catch (Exception ignored) {
                // If one provider fails or times out, try the next one
            }
        }
        return null;
    }

    /**
     * Extracts root/apex domain (e.g. www.agratas.com -> agratas.com, app.sub.agratas.com -> agratas.com)
     */
    private String extractRootDomain(String host) {
        String[] parts = host.split("\\.");
        if (parts.length >= 2) {
            // Handle common 2-part ccTLDs like .co.in, .co.uk, .gov.in
            if (parts.length >= 3 && parts[parts.length - 2].length() <= 3 && parts[parts.length - 1].length() <= 2) {
                return parts[parts.length - 3] + "." + parts[parts.length - 2] + "." + parts[parts.length - 1];
            }
            return parts[parts.length - 2] + "." + parts[parts.length - 1];
        }
        return host;
    }
}
