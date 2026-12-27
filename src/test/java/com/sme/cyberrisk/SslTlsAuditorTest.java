package com.sme.cyberrisk;

import com.sme.cyberrisk.model.Severity;
import com.sme.cyberrisk.service.scanner.SslTlsAuditor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.security.auth.x500.X500Principal;
import java.math.BigInteger;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class SslTlsAuditorTest {

    private SslTlsAuditor auditor;

    @BeforeEach
    void setUp() {
        auditor = new SslTlsAuditor();
    }

    private X509Certificate mockCert(String subjectDn, String issuerDn, int daysFromNow, String sigAlg, int rsaBits, List<List<?>> sans) throws Exception {
        X509Certificate cert = mock(X509Certificate.class);
        when(cert.getSubjectX500Principal()).thenReturn(new X500Principal(subjectDn));
        when(cert.getIssuerX500Principal()).thenReturn(new X500Principal(issuerDn));
        when(cert.getNotAfter()).thenReturn(Date.from(Instant.now().plus(daysFromNow, ChronoUnit.DAYS)));
        when(cert.getSigAlgName()).thenReturn(sigAlg);
        when(cert.getSubjectAlternativeNames()).thenReturn(sans);

        RSAPublicKey key = mock(RSAPublicKey.class);
        BigInteger modulus = BigInteger.ONE.shiftLeft(rsaBits - 1);
        when(key.getModulus()).thenReturn(modulus);
        when(cert.getPublicKey()).thenReturn(key);
        return cert;
    }

    @Test
    @DisplayName("Should pass validation for healthy TLS 1.3 certificate with matching wildcard SAN")
    void testHealthyWildcardCertificate() throws Exception {
        X509Certificate cert = mockCert(
            "CN=*.agratas.com",
            "CN=Let's Encrypt R3, O=Let's Encrypt",
            75,
            "SHA256withRSA",
            2048,
            List.of(List.of(2, "*.agratas.com"), List.of(2, "agratas.com"))
        );

        SslTlsAuditor.SslReport report = auditor.analyzeCertificate("app.agratas.com", cert, "TLSv1.3");
        assertTrue(report.valid());
        assertEquals("NONE", report.failureCategory());
        assertEquals(2048, report.keyBits());
        assertTrue(report.findings().isEmpty());
    }

    @Test
    @DisplayName("Should flag CRITICAL CERTIFICATE_EXPIRED when certificate is past NotAfter date")
    void testExpiredCertificate() throws Exception {
        X509Certificate cert = mockCert(
            "CN=expired.example.com",
            "CN=DigiCert Global CA",
            -10,
            "SHA256withRSA",
            2048,
            List.of(List.of(2, "expired.example.com"))
        );

        SslTlsAuditor.SslReport report = auditor.analyzeCertificate("expired.example.com", cert, "TLSv1.3");
        assertFalse(report.valid());
        assertEquals("CERTIFICATE_EXPIRED", report.failureCategory());
        assertTrue(report.findings().stream().anyMatch(f -> f.getSeverity() == Severity.CRITICAL));
    }

    @Test
    @DisplayName("Should flag HIGH SELF_SIGNED when subject equals issuer")
    void testSelfSignedCertificate() throws Exception {
        X509Certificate cert = mockCert(
            "CN=internal.sme.local",
            "CN=internal.sme.local",
            120,
            "SHA256withRSA",
            2048,
            List.of(List.of(2, "internal.sme.local"))
        );

        SslTlsAuditor.SslReport report = auditor.analyzeCertificate("internal.sme.local", cert, "TLSv1.2");
        assertFalse(report.valid());
        assertEquals("SELF_SIGNED", report.failureCategory());
        assertTrue(report.findings().stream().anyMatch(f -> f.getTitle().contains("Self-Signed")));
    }

    @Test
    @DisplayName("Should flag HOSTNAME_MISMATCH when SAN does not match target domain")
    void testHostnameMismatch() throws Exception {
        X509Certificate cert = mockCert(
            "CN=otherdomain.com",
            "CN=DigiCert Global CA",
            90,
            "SHA256withRSA",
            2048,
            List.of(List.of(2, "otherdomain.com"))
        );

        SslTlsAuditor.SslReport report = auditor.analyzeCertificate("mycompany.com", cert, "TLSv1.3");
        assertFalse(report.valid());
        assertEquals("HOSTNAME_MISMATCH", report.failureCategory());
        assertTrue(report.findings().stream().anyMatch(f -> f.getTitle().contains("Hostname Mismatch")));
    }

    @Test
    @DisplayName("Should flag WEAK_CRYPTO for SHA1 signature and 1024-bit RSA key")
    void testWeakCryptoAlgorithms() throws Exception {
        X509Certificate cert = mockCert(
            "CN=legacy.sme.com",
            "CN=Legacy Root CA",
            60,
            "SHA1withRSA",
            1024,
            List.of(List.of(2, "legacy.sme.com"))
        );

        SslTlsAuditor.SslReport report = auditor.analyzeCertificate("legacy.sme.com", cert, "TLSv1.2");
        assertFalse(report.valid());
        assertEquals("WEAK_CRYPTO", report.failureCategory());
        assertEquals(2, report.findings().size());
    }

    @Test
    @DisplayName("Should flag DEPRECATED_PROTOCOL when TLSv1.0 or TLSv1.1 is negotiated")
    void testDeprecatedProtocol() throws Exception {
        X509Certificate cert = mockCert(
            "CN=oldtls.sme.com",
            "CN=Trusted CA",
            90,
            "SHA256withRSA",
            2048,
            List.of(List.of(2, "oldtls.sme.com"))
        );

        SslTlsAuditor.SslReport report = auditor.analyzeCertificate("oldtls.sme.com", cert, "TLSv1");
        assertFalse(report.valid());
        assertEquals("DEPRECATED_PROTOCOL", report.failureCategory());
        assertTrue(report.findings().stream().anyMatch(f -> f.getTitle().contains("Deprecated Protocol")));
    }
}
