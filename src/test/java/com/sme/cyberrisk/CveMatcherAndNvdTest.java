package com.sme.cyberrisk;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sme.cyberrisk.model.Finding;
import com.sme.cyberrisk.model.Severity;
import com.sme.cyberrisk.model.VulnerabilityInfo;
import com.sme.cyberrisk.repository.VulnerabilityInfoRepository;
import com.sme.cyberrisk.service.NvdThreatIntelService;
import com.sme.cyberrisk.service.scanner.CveMatcher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class CveMatcherAndNvdTest {

    private VulnerabilityInfoRepository vulnRepo;
    private NvdThreatIntelService nvdService;
    private CveMatcher cveMatcher;

    @BeforeEach
    void setUp() {
        vulnRepo = mock(VulnerabilityInfoRepository.class);
        nvdService = new NvdThreatIntelService(vulnRepo, new ObjectMapper());
        cveMatcher = new CveMatcher(vulnRepo, null);
    }

    @Test
    @DisplayName("Should parse NIST NVD API 2.0 JSON payload accurately with CVSS v3.1 severity")
    void testParseNvdApiResponse() {
        String sampleNvdJson = """
            {
              "vulnerabilities": [
                {
                  "cve": {
                    "id": "CVE-2024-99999",
                    "descriptions": [
                      { "lang": "en", "value": "Critical buffer overflow in Apache HTTP Server module." }
                    ],
                    "metrics": {
                      "cvssMetricV31": [
                        { "cvssData": { "baseScore": 9.8, "baseSeverity": "CRITICAL" } }
                      ]
                    }
                  }
                },
                {
                  "cve": {
                    "id": "CVE-2024-88888",
                    "descriptions": [
                      { "lang": "en", "value": "Medium information disclosure in Apache headers." }
                    ],
                    "metrics": {
                      "cvssMetricV31": [
                        { "cvssData": { "baseScore": 5.3, "baseSeverity": "MEDIUM" } }
                      ]
                    }
                  }
                }
              ]
            }
            """;

        List<VulnerabilityInfo> parsed = nvdService.parseNvdResponse(sampleNvdJson, "Apache");
        assertEquals(2, parsed.size());

        VulnerabilityInfo first = parsed.get(0);
        assertEquals("CVE-2024-99999", first.getCveId());
        assertEquals(9.8, first.getCvssScore());
        assertEquals(Severity.CRITICAL, first.getSeverity());
        assertEquals("NIST_NVD_API", first.getSource());

        VulnerabilityInfo second = parsed.get(1);
        assertEquals("CVE-2024-88888", second.getCveId());
        assertEquals(Severity.MEDIUM, second.getSeverity());
    }

    @Test
    @DisplayName("Should match Apache version banner and open RDP/SMB ports against CVE catalog")
    void testCveMatcherBannerAndPorts() {
        VulnerabilityInfo apacheCve = new VulnerabilityInfo(
            "CVE-2021-41773", "Apache", "2\\.4\\.(49|50)", 7.5, Severity.HIGH,
            "Apache Path Traversal", "Desc", "Upgrade Apache"
        );
        VulnerabilityInfo rdpCve = new VulnerabilityInfo(
            "CVE-2019-0708", "RDP", ".*", 9.8, Severity.CRITICAL,
            "BlueKeep RCE", "Desc", "Block 3389"
        );

        when(vulnRepo.findAll()).thenReturn(List.of(apacheCve, rdpCve));

        List<Finding> findings = cveMatcher.matchBanners("Apache/2.4.49 (Unix)", List.of(80, 443, 3389));
        assertEquals(2, findings.size());
        assertTrue(findings.stream().anyMatch(f -> "CVE-2021-41773".equals(f.getCveId())));
        assertTrue(findings.stream().anyMatch(f -> "CVE-2019-0708".equals(f.getCveId())));
    }

    @Test
    @DisplayName("Should map CVSS scores to correct Severity buckets")
    void testCvssSeverityMapping() {
        assertEquals(Severity.CRITICAL, nvdService.mapCvssToSeverity(9.5));
        assertEquals(Severity.HIGH, nvdService.mapCvssToSeverity(7.5));
        assertEquals(Severity.MEDIUM, nvdService.mapCvssToSeverity(5.0));
        assertEquals(Severity.LOW, nvdService.mapCvssToSeverity(2.5));
    }
}
