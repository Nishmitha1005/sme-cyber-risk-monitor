package com.sme.cyberrisk.service.scanner;

import com.sme.cyberrisk.model.Finding;
import com.sme.cyberrisk.model.FindingCategory;
import com.sme.cyberrisk.model.VulnerabilityInfo;
import com.sme.cyberrisk.repository.VulnerabilityInfoRepository;
import com.sme.cyberrisk.service.NvdThreatIntelService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.*;

@Component
public class CveMatcher {

    private final VulnerabilityInfoRepository vulnRepo;
    private final NvdThreatIntelService nvdThreatIntelService;

    private static final List<String> TRACKED_PRODUCTS = List.of("Apache", "nginx", "OpenSSH", "IIS", "PHP", "Tomcat", "Log4j");

    @Autowired
    public CveMatcher(VulnerabilityInfoRepository vulnRepo, NvdThreatIntelService nvdThreatIntelService) {
        this.vulnRepo = vulnRepo;
        this.nvdThreatIntelService = nvdThreatIntelService;
    }

    public CveMatcher(VulnerabilityInfoRepository vulnRepo) {
        this(vulnRepo, null);
    }

    public List<Finding> matchBanners(String serverBanner, List<Integer> openPorts) {
        List<Finding> findings = new ArrayList<>();
        if (serverBanner == null && openPorts == null) return findings;

        String lowerBanner = serverBanner != null ? serverBanner.toLowerCase() : "";

        // If a known web/server product banner is detected, enrich cache from NIST NVD (with fast H2 cache & offline fallback)
        if (nvdThreatIntelService != null && !lowerBanner.isBlank() && !lowerBanner.equals("none")) {
            for (String product : TRACKED_PRODUCTS) {
                if (lowerBanner.contains(product.toLowerCase())) {
                    nvdThreatIntelService.syncKeyword(product, false);
                }
            }
        }

        // Query database CVE catalog (offline seed + cached NIST NVD entries)
        List<VulnerabilityInfo> allVulns = vulnRepo.findAll();
        Set<String> emittedCveIds = new HashSet<>();

        for (VulnerabilityInfo v : allVulns) {
            boolean matched = false;

            if (!lowerBanner.isBlank() && !lowerBanner.equals("none")
                && lowerBanner.contains(v.getComponent().toLowerCase())) {
                if (v.getAffectedVersionRegex() == null || v.getAffectedVersionRegex().isBlank()) {
                    matched = true;
                } else {
                    try {
                        if (lowerBanner.matches(".*" + v.getAffectedVersionRegex() + ".*")) {
                            matched = true;
                        }
                    } catch (Exception ignored) {
                        matched = true;
                    }
                }
            }

            // Port-based vulnerability flags
            if (openPorts != null) {
                if (v.getComponent().equalsIgnoreCase("RDP") && openPorts.contains(3389)) {
                    matched = true;
                }
                if (v.getComponent().equalsIgnoreCase("SMB") && openPorts.contains(445)) {
                    matched = true;
                }
                if (v.getComponent().equalsIgnoreCase("Telnet") && openPorts.contains(23)) {
                    matched = true;
                }
            }

            if (matched && emittedCveIds.add(v.getCveId())) {
                String sourceBadge = "NIST_NVD_API".equals(v.getSource()) ? " [NIST NVD]" : "";
                Finding f = new Finding(
                    FindingCategory.VULNERABILITY_CVE,
                    v.getSeverity(),
                    "[" + v.getCveId() + "] " + v.getTitle() + sourceBadge,
                    "CVSS: " + v.getCvssScore() + " (" + v.getSeverity().getLabel() + ") - " + v.getDescription(),
                    v.getRemediation(),
                    "20 mins"
                );
                f.setCveId(v.getCveId());
                findings.add(f);
            }
        }

        return findings;
    }
}
