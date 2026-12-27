package com.sme.cyberrisk.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sme.cyberrisk.model.Severity;
import com.sme.cyberrisk.model.VulnerabilityInfo;
import com.sme.cyberrisk.repository.VulnerabilityInfoRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;

@Service
public class NvdThreatIntelService {

    private static final Logger log = LoggerFactory.getLogger(NvdThreatIntelService.class);

    private final VulnerabilityInfoRepository vulnRepo;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    @Value("${sme.nvd.enabled:true}")
    private boolean nvdEnabled;

    @Value("${sme.nvd.api-url:https://services.nvd.nist.gov/rest/json/cves/2.0}")
    private String apiUrl;

    @Value("${sme.nvd.api-key:}")
    private String apiKey;

    @Value("${sme.nvd.timeout-ms:4000}")
    private int timeoutMs;

    @Value("${sme.nvd.cache-hours:24}")
    private int cacheHours;

    public record SyncResult(String keyword, int fetchedCount, boolean fromCache, boolean onlineSuccess, String message) {}

    public NvdThreatIntelService(VulnerabilityInfoRepository vulnRepo, ObjectMapper objectMapper) {
        this.vulnRepo = vulnRepo;
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofMillis(3000))
            .build();
    }

    /**
     * Lookup CVEs for a detected component (e.g., "Apache", "nginx", "OpenSSH").
     * Uses H2 cache if fresh within cacheHours; otherwise queries live NIST NVD API 2.0
     * with automatic offline fallback.
     */
    public SyncResult syncKeyword(String componentKeyword, boolean forceRefresh) {
        if (componentKeyword == null || componentKeyword.isBlank()) {
            return new SyncResult("", 0, true, false, "Empty keyword skipped.");
        }

        String normalized = componentKeyword.trim();

        // Check H2 local cache freshness
        List<VulnerabilityInfo> cached = vulnRepo.findByComponentIgnoreCase(normalized);
        if (!forceRefresh && !cached.isEmpty()) {
            LocalDateTime threshold = LocalDateTime.now().minusHours(cacheHours);
            boolean hasFreshNvdEntry = cached.stream()
                .anyMatch(v -> "NIST_NVD_API".equals(v.getSource())
                    && v.getLastSyncedAt() != null
                    && v.getLastSyncedAt().isAfter(threshold));
            if (hasFreshNvdEntry) {
                return new SyncResult(normalized, cached.size(), true, true,
                    "Served " + cached.size() + " CVEs for '" + normalized + "' from local H2 cache.");
            }
        }

        if (!nvdEnabled) {
            return new SyncResult(normalized, cached.size(), true, false,
                "Live NVD API disabled; using offline catalog (" + cached.size() + " signatures).");
        }

        try {
            String encoded = URLEncoder.encode(normalized, StandardCharsets.UTF_8);
            String fullUrl = apiUrl + "?keywordSearch=" + encoded + "&resultsPerPage=5";

            HttpRequest.Builder reqBuilder = HttpRequest.newBuilder()
                .uri(URI.create(fullUrl))
                .timeout(Duration.ofMillis(Math.max(1500, timeoutMs)))
                .header("Accept", "application/json")
                .header("User-Agent", "SME-Cybersecurity-Risk-Monitor/2.0")
                .GET();

            if (apiKey != null && !apiKey.isBlank()) {
                reqBuilder.header("apiKey", apiKey.trim());
            }

            HttpResponse<String> response = httpClient.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() == 200 && response.body() != null) {
                List<VulnerabilityInfo> parsed = parseNvdResponse(response.body(), normalized);
                int savedCount = upsertVulnerabilities(parsed);
                return new SyncResult(normalized, savedCount, false, true,
                    "Live NIST NVD API 2.0 sync succeeded: cached " + savedCount + " CVEs for '" + normalized + "'.");
            } else {
                log.warn("NIST NVD API returned HTTP {} for '{}'; falling back to offline catalog.", response.statusCode(), normalized);
                return new SyncResult(normalized, cached.size(), true, false,
                    "NVD API returned HTTP " + response.statusCode() + "; using offline H2 fallback.");
            }
        } catch (Exception e) {
            log.info("NIST NVD API unreachable for '{}' ({}); seamlessly using offline H2 CVE catalog.", normalized, e.getMessage());
            return new SyncResult(normalized, cached.size(), true, false,
                "Offline fallback active (" + e.getClass().getSimpleName() + "); using local H2 catalog.");
        }
    }

    /**
     * Parses a NIST NVD API v2.0 JSON payload into VulnerabilityInfo entities.
     */
    public List<VulnerabilityInfo> parseNvdResponse(String jsonBody, String component) {
        List<VulnerabilityInfo> results = new ArrayList<>();
        try {
            JsonNode root = objectMapper.readTree(jsonBody);
            JsonNode vulnerabilities = root.path("vulnerabilities");
            if (!vulnerabilities.isArray()) {
                return results;
            }

            for (JsonNode wrapper : vulnerabilities) {
                JsonNode cveNode = wrapper.path("cve");
                String cveId = cveNode.path("id").asText("").trim();
                if (cveId.isEmpty()) continue;

                // Extract English description
                String description = "Vulnerability reported in NIST National Vulnerability Database.";
                JsonNode descriptions = cveNode.path("descriptions");
                if (descriptions.isArray()) {
                    for (JsonNode d : descriptions) {
                        if ("en".equalsIgnoreCase(d.path("lang").asText())) {
                            description = d.path("value").asText(description);
                            break;
                        }
                    }
                }
                if (description.length() > 1800) {
                    description = description.substring(0, 1800) + "...";
                }

                // Extract CVSS v3.1 (or v3.0 / v2) base score
                double score = 5.0;
                JsonNode metrics = cveNode.path("metrics");
                if (metrics.has("cvssMetricV31") && metrics.path("cvssMetricV31").size() > 0) {
                    score = metrics.path("cvssMetricV31").get(0).path("cvssData").path("baseScore").asDouble(5.0);
                } else if (metrics.has("cvssMetricV30") && metrics.path("cvssMetricV30").size() > 0) {
                    score = metrics.path("cvssMetricV30").get(0).path("cvssData").path("baseScore").asDouble(5.0);
                } else if (metrics.has("cvssMetricV2") && metrics.path("cvssMetricV2").size() > 0) {
                    score = metrics.path("cvssMetricV2").get(0).path("cvssData").path("baseScore").asDouble(5.0);
                }

                Severity severity = mapCvssToSeverity(score);
                String title = component + " Vulnerability (" + cveId + ")";
                String remediation = "Review vendor security advisory for " + cveId
                    + " and upgrade " + component + " to the latest patched stable release.";

                VulnerabilityInfo info = new VulnerabilityInfo(
                    cveId,
                    component,
                    ".*",
                    score,
                    severity,
                    title,
                    description,
                    remediation
                );
                info.setSource("NIST_NVD_API");
                info.setLastSyncedAt(LocalDateTime.now());
                results.add(info);
            }
        } catch (Exception e) {
            log.warn("Failed to parse NIST NVD JSON response: {}", e.getMessage());
        }
        return results;
    }

    private int upsertVulnerabilities(List<VulnerabilityInfo> parsed) {
        int count = 0;
        for (VulnerabilityInfo incoming : parsed) {
            Optional<VulnerabilityInfo> existingOpt = vulnRepo.findByCveId(incoming.getCveId());
            if (existingOpt.isPresent()) {
                VulnerabilityInfo existing = existingOpt.get();
                existing.setCvssScore(incoming.getCvssScore());
                existing.setSeverity(incoming.getSeverity());
                existing.setDescription(incoming.getDescription());
                existing.setSource("NIST_NVD_API");
                existing.setLastSyncedAt(LocalDateTime.now());
                vulnRepo.save(existing);
            } else {
                vulnRepo.save(incoming);
            }
            count++;
        }
        return count;
    }

    public Severity mapCvssToSeverity(double cvssScore) {
        if (cvssScore >= 9.0) return Severity.CRITICAL;
        if (cvssScore >= 7.0) return Severity.HIGH;
        if (cvssScore >= 4.0) return Severity.MEDIUM;
        return Severity.LOW;
    }

    public long getTotalCachedCves() {
        return vulnRepo.count();
    }

    public long getLiveSyncedCveCount() {
        return vulnRepo.countBySource("NIST_NVD_API");
    }

    public List<VulnerabilityInfo> getAllCachedVulnerabilities() {
        return vulnRepo.findAll();
    }
}
