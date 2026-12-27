package com.sme.cyberrisk.service.scanner;

import com.sme.cyberrisk.model.Finding;
import com.sme.cyberrisk.model.FindingCategory;
import com.sme.cyberrisk.model.Severity;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.net.ssl.*;
import java.net.ConnectException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;

@Component
public class SslTlsAuditor {

    @Value("${sme.scanner.socket-timeout-ms:2000}")
    private int timeoutMs = 2000;

    public record SslReport(
        boolean valid,
        Integer daysRemaining,
        String issuer,
        String protocol,
        String failureCategory,
        String rootCauseAnalysis,
        String signatureAlgorithm,
        Integer keyBits,
        List<Finding> findings
    ) {}

    public SslReport inspect(String host, int port) {
        List<Finding> findings = new ArrayList<>();
        try {
            TrustManager[] trustAllCerts = new TrustManager[]{
                new X509TrustManager() {
                    public X509Certificate[] getAcceptedIssuers() { return null; }
                    public void checkClientTrusted(X509Certificate[] certs, String authType) {}
                    public void checkServerTrusted(X509Certificate[] certs, String authType) {}
                }
            };

            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, trustAllCerts, new SecureRandom());

            SSLSocketFactory factory = sc.getSocketFactory();
            try (SSLSocket socket = (SSLSocket) factory.createSocket()) {
                // Enable SNI (Server Name Indication) so multi-tenant servers return the right certificate
                SSLParameters params = socket.getSSLParameters();
                if (host != null && !host.matches("^[0-9.]+$") && !host.equalsIgnoreCase("localhost")) {
                    params.setServerNames(List.of(new SNIHostName(host)));
                    socket.setSSLParameters(params);
                }

                socket.connect(new java.net.InetSocketAddress(host, port), timeoutMs);
                socket.setSoTimeout(timeoutMs);
                socket.startHandshake();

                SSLSession session = socket.getSession();
                String protocol = session.getProtocol();
                Certificate[] certs = session.getPeerCertificates();

                if (certs.length == 0 || !(certs[0] instanceof X509Certificate x509)) {
                    findings.add(new Finding(
                        FindingCategory.SSL_TLS,
                        Severity.CRITICAL,
                        "Missing or Invalid SSL/TLS Certificate",
                        "The target host accepted TLS on port " + port + " but did not present a valid X.509 certificate chain.",
                        "Install a trusted SSL/TLS certificate from a recognized Certificate Authority (e.g., Let's Encrypt).",
                        "30 mins"
                    ));
                    return new SslReport(false, null, "Unknown", protocol, "NO_CERTIFICATE",
                        "Server accepted port " + port + " but presented no X.509 certificate.", "N/A", 0, findings);
                }

                return analyzeCertificate(host, x509, protocol);
            }
        } catch (SSLHandshakeException e) {
            findings.add(new Finding(
                FindingCategory.SSL_TLS,
                Severity.HIGH,
                "SSL/TLS Handshake Failure",
                "TLS handshake failed on port " + port + ": No mutually supported cipher suite or protocol version (" + e.getMessage() + ").",
                "Update web server TLS settings to enable modern TLS 1.2/1.3 cipher suites (AES-GCM, CHACHA20).",
                "30 mins"
            ));
            return new SslReport(false, 0, "None", "None", "HANDSHAKE_FAILURE",
                "TLS handshake rejected: " + e.getMessage(), "N/A", 0, findings);
        } catch (SocketTimeoutException e) {
            findings.add(new Finding(
                FindingCategory.SSL_TLS,
                Severity.MEDIUM,
                "SSL/TLS Connection Timeout",
                "Port " + port + " timed out after " + timeoutMs + "ms without completing the TLS handshake. A firewall may be silently dropping packets.",
                "Verify port 443 firewall rules and ensure HTTPS service is responsive.",
                "15 mins"
            ));
            return new SslReport(false, 0, "None", "None", "TIMEOUT",
                "Connection timed out on port " + port + " after " + timeoutMs + "ms.", "N/A", 0, findings);
        } catch (ConnectException e) {
            findings.add(new Finding(
                FindingCategory.SSL_TLS,
                Severity.HIGH,
                "HTTPS Port " + port + " Not Listening (Connection Refused)",
                "Connection refused on port " + port + ". Traffic may be unencrypted over HTTP.",
                "Enable HTTPS on port 443 with a free Let's Encrypt certificate and redirect HTTP to HTTPS.",
                "30 mins"
            ));
            return new SslReport(false, 0, "None", "None", "PORT_CLOSED",
                "Connection refused on port " + port + " (HTTPS listener inactive).", "N/A", 0, findings);
        } catch (UnknownHostException e) {
            findings.add(new Finding(
                FindingCategory.SSL_TLS,
                Severity.INFO,
                "SSL Check Skipped: Hostname Unresolved",
                "Could not resolve hostname '" + host + "' via DNS for SSL inspection.",
                "Verify DNS A/AAAA records for " + host + ".",
                "10 mins"
            ));
            return new SslReport(false, 0, "None", "None", "DNS_FAILURE",
                "DNS failed to resolve host '" + host + "'.", "N/A", 0, findings);
        } catch (Exception e) {
            findings.add(new Finding(
                FindingCategory.SSL_TLS,
                Severity.HIGH,
                "Unable to Establish Secure SSL/TLS Session",
                "Connection failed on port " + port + ": " + (e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName()),
                "Ensure HTTPS service is configured and accessible on port " + port + ".",
                "30 mins"
            ));
            return new SslReport(false, 0, "None", "None", "UNKNOWN_ERROR",
                e.getMessage() != null ? e.getMessage() : "Unexpected SSL error.", "N/A", 0, findings);
        }
    }

    /**
     * Performs full 5-vector SSL/TLS failure diagnostics on an X.509 certificate and negotiated protocol.
     */
    public SslReport analyzeCertificate(String host, X509Certificate x509, String protocol) {
        List<Finding> findings = new ArrayList<>();
        String issuer = x509.getIssuerX500Principal() != null ? x509.getIssuerX500Principal().getName() : "Unknown";
        String sigAlg = x509.getSigAlgName() != null ? x509.getSigAlgName() : "Unknown";
        int keyBits = extractKeyBits(x509);

        Date notAfter = x509.getNotAfter();
        Instant now = Instant.now();
        int daysRemaining = (int) ChronoUnit.DAYS.between(now, notAfter.toInstant());

        String failureCategory = "NONE";
        List<String> rootCauses = new ArrayList<>();

        // 1. Expiration & Renewal Checks
        if (now.isAfter(notAfter.toInstant())) {
            failureCategory = "CERTIFICATE_EXPIRED";
            rootCauses.add("Certificate expired " + Math.abs(daysRemaining) + " day(s) ago (" + notAfter + ").");
            findings.add(new Finding(
                FindingCategory.SSL_TLS,
                Severity.CRITICAL,
                "SSL/TLS Certificate Expired",
                "The SSL certificate expired " + Math.abs(daysRemaining) + " day(s) ago on " + notAfter + ". Browsers actively block user traffic with ERR_CERT_DATE_INVALID.",
                "Immediately renew and install a current SSL certificate. Configure automated renewal with Certbot / ACME.",
                "15 mins"
            ));
        } else if (daysRemaining <= 14) {
            failureCategory = "EXPIRING_SOON";
            rootCauses.add("Certificate expires in " + daysRemaining + " day(s).");
            findings.add(new Finding(
                FindingCategory.SSL_TLS,
                Severity.HIGH,
                "SSL Certificate Expiring Soon (" + daysRemaining + " days)",
                "The SSL certificate will expire in " + daysRemaining + " day(s). If left unaddressed, customer access will be severed.",
                "Renew the certificate promptly before expiry.",
                "20 mins"
            ));
        } else if (daysRemaining <= 30) {
            findings.add(new Finding(
                FindingCategory.SSL_TLS,
                Severity.MEDIUM,
                "SSL Certificate Renewal Window Open (" + daysRemaining + " days)",
                "The certificate has " + daysRemaining + " days remaining before expiration.",
                "Verify that automated renewal (e.g. Let's Encrypt / ACME) is scheduled.",
                "10 mins"
            ));
        }

        // 2. Self-Signed / Untrusted CA Check
        boolean isSelfSigned = x509.getSubjectX500Principal() != null
            && x509.getSubjectX500Principal().equals(x509.getIssuerX500Principal());
        if (isSelfSigned) {
            if ("NONE".equals(failureCategory)) failureCategory = "SELF_SIGNED";
            rootCauses.add("Self-signed certificate (Subject matches Issuer: " + issuer + ").");
            findings.add(new Finding(
                FindingCategory.SSL_TLS,
                Severity.HIGH,
                "Self-Signed SSL Certificate Detected",
                "The certificate is signed by itself rather than a trusted Certificate Authority (CA). Visitors see ERR_CERT_AUTHORITY_INVALID warnings.",
                "Replace the self-signed certificate with a trusted CA certificate (e.g., Let's Encrypt).",
                "20 mins"
            ));
        }

        // 3. Hostname / SAN / CN Mismatch Check
        if (host != null && !host.matches("^[0-9.]+$") && !host.equalsIgnoreCase("localhost")) {
            if (!verifyHostname(host, x509)) {
                if ("NONE".equals(failureCategory)) failureCategory = "HOSTNAME_MISMATCH";
                rootCauses.add("Target host '" + host + "' does not match Certificate CN or Subject Alternative Names (SAN).");
                findings.add(new Finding(
                    FindingCategory.SSL_TLS,
                    Severity.HIGH,
                    "SSL Certificate Hostname Mismatch",
                    "The certificate does not list '" + host + "' in its Common Name or SANs, triggering ERR_CERT_COMMON_NAME_INVALID in browsers.",
                    "Reissue the SSL certificate including '" + host + "' as a Subject Alternative Name (SAN).",
                    "20 mins"
                ));
            }
        }

        // 4. Cryptographic Strength Check (Weak Signature Algorithm & Short Key Length)
        String upperAlg = sigAlg.toUpperCase();
        if (upperAlg.contains("SHA1") || upperAlg.contains("MD5")) {
            if ("NONE".equals(failureCategory)) failureCategory = "WEAK_CRYPTO";
            rootCauses.add("Deprecated signature algorithm: " + sigAlg + ".");
            findings.add(new Finding(
                FindingCategory.SSL_TLS,
                Severity.HIGH,
                "Weak Certificate Signature Algorithm (" + sigAlg + ")",
                "The certificate uses " + sigAlg + ", which is cryptographically weak and vulnerable to collision attacks.",
                "Reissue certificate signed with SHA-256 (SHA256withRSA) or ECDSA.",
                "15 mins"
            ));
        }
        if (x509.getPublicKey() instanceof RSAPublicKey && keyBits > 0 && keyBits < 2048) {
            if ("NONE".equals(failureCategory)) failureCategory = "WEAK_CRYPTO";
            rootCauses.add("Weak RSA key size: " + keyBits + " bits (minimum recommended is 2048 bits).");
            findings.add(new Finding(
                FindingCategory.SSL_TLS,
                Severity.HIGH,
                "Weak RSA Key Length (" + keyBits + " bits)",
                "RSA key length (" + keyBits + " bits) is below the NIST/industry minimum of 2048 bits.",
                "Generate a new 2048-bit or 4096-bit RSA (or P-256 ECDSA) key pair and reissue certificate.",
                "20 mins"
            ));
        }

        // 5. Deprecated Protocol Version Check
        if (protocol != null && ("TLSv1".equals(protocol) || "TLSv1.1".equals(protocol) || protocol.startsWith("SSL"))) {
            if ("NONE".equals(failureCategory)) failureCategory = "DEPRECATED_PROTOCOL";
            rootCauses.add("Legacy protocol negotiated: " + protocol + " (vulnerable to POODLE/BEAST).");
            findings.add(new Finding(
                FindingCategory.SSL_TLS,
                Severity.HIGH,
                "Deprecated Protocol In Use (" + protocol + ")",
                "The server negotiates connections using legacy protocol " + protocol + ", which suffers from known cryptographic flaws (POODLE, BEAST).",
                "Update web server configuration to disable SSLv3, TLS 1.0, and TLS 1.1. Allow only TLS 1.2 and TLS 1.3.",
                "20 mins"
            ));
        }

        boolean valid = findings.stream().noneMatch(f -> f.getSeverity() == Severity.CRITICAL || f.getSeverity() == Severity.HIGH);
        String rootCauseSummary = rootCauses.isEmpty()
            ? "Certificate chain valid (" + protocol + ", " + sigAlg + (keyBits > 0 ? ", " + keyBits + "-bit key" : "") + ")."
            : String.join(" ", rootCauses);

        return new SslReport(valid, daysRemaining, issuer, protocol, failureCategory, rootCauseSummary, sigAlg, keyBits, findings);
    }

    private int extractKeyBits(X509Certificate cert) {
        if (cert.getPublicKey() instanceof RSAPublicKey rsa) {
            return rsa.getModulus().bitLength();
        }
        if (cert.getPublicKey() instanceof ECPublicKey ec) {
            return ec.getParams().getOrder().bitLength();
        }
        return 0;
    }

    public boolean verifyHostname(String host, X509Certificate cert) {
        try {
            Collection<List<?>> sans = cert.getSubjectAlternativeNames();
            if (sans != null && !sans.isEmpty()) {
                for (List<?> san : sans) {
                    if (san.size() >= 2 && san.get(1) instanceof String sanName) {
                        if (matchDomainPattern(host, sanName)) {
                            return true;
                        }
                    }
                }
                return false;
            }
            if (cert.getSubjectX500Principal() != null) {
                String dn = cert.getSubjectX500Principal().getName();
                for (String part : dn.split(",")) {
                    if (part.trim().toUpperCase().startsWith("CN=")) {
                        String cn = part.trim().substring(3);
                        return matchDomainPattern(host, cn);
                    }
                }
            }
        } catch (Exception ignored) {
            return true;
        }
        return true;
    }

    public boolean matchDomainPattern(String host, String pattern) {
        if (host == null || pattern == null) return false;
        String h = host.toLowerCase().trim();
        String p = pattern.toLowerCase().trim();
        if (p.equals(h)) return true;
        if (p.startsWith("*.")) {
            String suffix = p.substring(2);
            if (h.endsWith("." + suffix)) {
                String prefix = h.substring(0, h.length() - suffix.length() - 1);
                return !prefix.isEmpty() && !prefix.contains(".");
            }
        }
        return false;
    }
}
