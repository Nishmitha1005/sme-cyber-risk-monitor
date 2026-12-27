package com.sme.cyberrisk;

import com.sme.cyberrisk.service.scanner.DnsEmailAuditor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DnsEmailAuditorTest {

    private final DnsEmailAuditor auditor = new DnsEmailAuditor();

    @Test
    @DisplayName("Should skip DNS email checks for IPv4 addresses and localhost")
    void testSkipIpAndLocalhost() {
        DnsEmailAuditor.EmailReport ipReport = auditor.auditDomain("192.168.1.100");
        assertEquals("N/A (IP Address)", ipReport.spfRecord());
        assertEquals("N/A (IP Address)", ipReport.dmarcRecord());
        assertFalse(ipReport.spoofable());
        assertTrue(ipReport.findings().isEmpty());

        DnsEmailAuditor.EmailReport localReport = auditor.auditDomain("http://localhost:8085");
        assertEquals("N/A (IP Address)", localReport.dmarcRecord());
        assertFalse(localReport.spoofable());
    }

    @Test
    @DisplayName("Should handle null or blank domains gracefully")
    void testBlankDomain() {
        DnsEmailAuditor.EmailReport blank = auditor.auditDomain("   ");
        assertEquals("N/A", blank.spfRecord());
        assertFalse(blank.spoofable());
    }
}
