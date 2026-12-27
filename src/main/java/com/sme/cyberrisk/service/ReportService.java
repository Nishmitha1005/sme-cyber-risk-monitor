package com.sme.cyberrisk.service;

import com.sme.cyberrisk.model.*;
import com.sme.cyberrisk.repository.AssetRepository;
import com.sme.cyberrisk.repository.FindingRepository;
import com.sme.cyberrisk.repository.ScanResultRepository;
import com.sme.cyberrisk.repository.SecurityAlertRepository;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.stream.Collectors;

@Service
public class ReportService {

    private final AssetRepository assetRepo;
    private final ScanResultRepository scanRepo;
    private final FindingRepository findingRepo;
    private final ComplianceService complianceService;
    private final RiskScoringService riskScoringService;
    private final SecurityAlertRepository alertRepo;

    public ReportService(
        AssetRepository assetRepo,
        ScanResultRepository scanRepo,
        FindingRepository findingRepo,
        ComplianceService complianceService,
        RiskScoringService riskScoringService,
        SecurityAlertRepository alertRepo
    ) {
        this.assetRepo = assetRepo;
        this.scanRepo = scanRepo;
        this.findingRepo = findingRepo;
        this.complianceService = complianceService;
        this.riskScoringService = riskScoringService;
        this.alertRepo = alertRepo;
    }

    public record ExecutiveDashboardStats(
        int companyHealthScore,
        int companyRiskScore,
        String companyGrade,
        String overallRiskLevel,
        long totalAssets,
        long criticalAssets,
        long highRiskAssets,
        long totalFindings,
        long criticalFindings,
        long highFindings,
        long mediumFindings,
        long lowFindings,
        int complianceScore,
        long unacknowledgedAlerts,
        Map<String, Integer> threatVectorScores,
        List<Finding> topRisks,
        List<Finding> quickWins,
        List<ScanResult> recentScans
    ) {}

    public ExecutiveDashboardStats getDashboardStats() {
        List<Asset> assets = assetRepo.findAll();
        long totalAssets = assets.size();

        int avgRisk = 0;
        if (!assets.isEmpty()) {
            double sum = assets.stream().mapToInt(Asset::getCurrentRiskScore).sum();
            avgRisk = (int) Math.round(sum / assets.size());
        }

        ComplianceService.ComplianceSummary comp = complianceService.getSummary();
        // Blend in governance score (15% weight)
        int governancePenalty = (100 - comp.overallScorePercentage()) / 4;
        int compositeRisk = Math.min(100, Math.max(0, (int) Math.round((avgRisk * 0.85) + (governancePenalty * 0.15))));
        int companyHealth = Math.max(0, 100 - compositeRisk);

        String riskLevel = riskScoringService.determineLevel(compositeRisk);
        String grade = riskScoringService.determineGrade(companyHealth);

        long criticalAssets = assets.stream().filter(a -> "Critical".equalsIgnoreCase(a.getCurrentRiskLevel())).count();
        long highAssets = assets.stream().filter(a -> "High".equalsIgnoreCase(a.getCurrentRiskLevel())).count();

        List<Finding> allFindings = findingRepo.findAll();
        long critFindings = allFindings.stream().filter(f -> f.getSeverity() == Severity.CRITICAL).count();
        long highFindings = allFindings.stream().filter(f -> f.getSeverity() == Severity.HIGH).count();
        long medFindings = allFindings.stream().filter(f -> f.getSeverity() == Severity.MEDIUM).count();
        long lowFindings = allFindings.stream().filter(f -> f.getSeverity() == Severity.LOW).count();

        // Compute live Threat Vector Risk Distribution across the 5 categories (0-100 scale)
        Map<String, Integer> vectorScores = computeThreatVectorScores(allFindings, Math.max(1, assets.size()));

        List<Finding> topRisks = allFindings.stream()
            .filter(f -> f.getSeverity() == Severity.CRITICAL || f.getSeverity() == Severity.HIGH)
            .distinct()
            .limit(6)
            .collect(Collectors.toList());

        List<Finding> quickWins = allFindings.stream()
            .filter(f -> f.getRemediationTimeEstimate() != null &&
                        (f.getRemediationTimeEstimate().contains("5 min") || f.getRemediationTimeEstimate().contains("10 min")))
            .distinct()
            .limit(5)
            .collect(Collectors.toList());

        List<ScanResult> recentScans = scanRepo.findTop10ByOrderByScanDateDesc();
        long unackAlerts = alertRepo.countByAcknowledgedFalse();

        return new ExecutiveDashboardStats(
            companyHealth,
            compositeRisk,
            grade,
            riskLevel,
            totalAssets,
            criticalAssets,
            highAssets,
            allFindings.size(),
            critFindings,
            highFindings,
            medFindings,
            lowFindings,
            comp.overallScorePercentage(),
            unackAlerts,
            vectorScores,
            topRisks,
            quickWins,
            recentScans
        );
    }

    private Map<String, Integer> computeThreatVectorScores(List<Finding> allFindings, long assetCount) {
        Map<FindingCategory, List<Finding>> grouped = allFindings.stream()
            .collect(Collectors.groupingBy(Finding::getCategory));

        Map<String, Integer> result = new LinkedHashMap<>();
        result.put("Network Ports", normalizeVector(grouped.get(FindingCategory.NETWORK_PORTS), 35, assetCount));
        result.put("SSL/TLS Health", normalizeVector(grouped.get(FindingCategory.SSL_TLS), 30, assetCount));
        result.put("HTTP Headers", normalizeVector(grouped.get(FindingCategory.HTTP_HEADERS), 25, assetCount));
        result.put("Email / Phishing", normalizeVector(grouped.get(FindingCategory.EMAIL_SECURITY), 30, assetCount));
        result.put("CVE Matching", normalizeVector(grouped.get(FindingCategory.VULNERABILITY_CVE), 35, assetCount));
        return result;
    }

    private int normalizeVector(List<Finding> findings, int maxPerAsset, long assetCount) {
        if (findings == null || findings.isEmpty()) return 0;
        int penaltySum = findings.stream().mapToInt(f -> f.getSeverity().getPenaltyScore()).sum();
        double denominator = Math.max(1.0, maxPerAsset * Math.max(1.0, assetCount * 0.6));
        return Math.min(100, (int) Math.round((penaltySum / denominator) * 100.0));
    }
}
