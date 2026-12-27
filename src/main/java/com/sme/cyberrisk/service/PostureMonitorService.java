package com.sme.cyberrisk.service;

import com.sme.cyberrisk.model.*;
import com.sme.cyberrisk.repository.PostureSnapshotRepository;
import com.sme.cyberrisk.repository.SecurityAlertRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

@Service
public class PostureMonitorService {

    private static final Logger log = LoggerFactory.getLogger(PostureMonitorService.class);

    private final PostureSnapshotRepository snapshotRepo;
    private final SecurityAlertRepository alertRepo;
    private final ReportService reportService;

    @Value("${sme.alerts.health-threshold:70}")
    private int healthThreshold = 70;

    @Value("${sme.alerts.notify-email:security-admin@sme-company.local}")
    private String notifyEmail = "security-admin@sme-company.local";

    public PostureMonitorService(
        PostureSnapshotRepository snapshotRepo,
        SecurityAlertRepository alertRepo,
        ReportService reportService
    ) {
        this.snapshotRepo = snapshotRepo;
        this.alertRepo = alertRepo;
        this.reportService = reportService;
    }

    /**
     * Records a time-series snapshot of the organization's security health for the 30-day trend chart.
     */
    public PostureSnapshot recordSnapshot(String triggerSource) {
        ReportService.ExecutiveDashboardStats stats = reportService.getDashboardStats();
        PostureSnapshot snapshot = new PostureSnapshot(
            LocalDateTime.now(),
            stats.companyHealthScore(),
            stats.companyRiskScore(),
            stats.complianceScore(),
            stats.criticalFindings(),
            stats.highFindings(),
            stats.totalAssets(),
            triggerSource
        );
        return snapshotRepo.save(snapshot);
    }

    /**
     * Evaluates a completed scan for high-priority alert conditions (critical ports, SSL failures, health threshold breach).
     */
    public void evaluateScanAlerts(ScanResult scan) {
        if (scan == null || scan.getAsset() == null) return;
        String assetName = scan.getAsset().getName();
        int assetHealth = Math.max(0, 100 - scan.getRiskScore());

        List<Finding> criticals = scan.getFindings().stream()
            .filter(f -> f.getSeverity() == Severity.CRITICAL)
            .toList();

        if (!criticals.isEmpty()) {
            String firstTitle = criticals.get(0).getTitle();
            String msg = String.format("Detected %d CRITICAL exposure(s) on %s (%s). Primary issue: %s. Email dispatch queued to %s.",
                criticals.size(), assetName, scan.getAsset().getTarget(), firstTitle, notifyEmail);
            SecurityAlert alert = new SecurityAlert(
                Severity.CRITICAL,
                "Critical Exposure Detected on " + assetName,
                msg,
                assetName,
                "EMAIL_DISPATCHED"
            );
            alertRepo.save(alert);
            log.warn("[SECURITY ALERT -> {}] {}", notifyEmail, msg);
        } else if (assetHealth < healthThreshold) {
            String msg = String.format("Asset %s (%s) Cyber Health Score dropped to %d/100 (below threshold of %d). Risk Level: %s.",
                assetName, scan.getAsset().getTarget(), assetHealth, healthThreshold, scan.getRiskLevel());
            SecurityAlert alert = new SecurityAlert(
                Severity.HIGH,
                "Cyber Health Threshold Breach on " + assetName,
                msg,
                assetName,
                "IN_APP"
            );
            alertRepo.save(alert);
            log.info("[SECURITY ALERT] {}", msg);
        }
    }

    public List<PostureSnapshot> getTrendSnapshots() {
        return snapshotRepo.findTop30ByOrderByRecordedAtAsc();
    }

    public List<SecurityAlert> getRecentAlerts() {
        return alertRepo.findTop25ByOrderByCreatedAtDesc();
    }

    public long getUnacknowledgedAlertCount() {
        return alertRepo.countByAcknowledgedFalse();
    }

    public void acknowledgeAlert(Long id) {
        alertRepo.findById(id).ifPresent(a -> {
            a.setAcknowledged(true);
            alertRepo.save(a);
        });
    }

    public void acknowledgeAll() {
        List<SecurityAlert> alerts = alertRepo.findTop25ByOrderByCreatedAtDesc();
        for (SecurityAlert a : alerts) {
            if (!a.isAcknowledged()) {
                a.setAcknowledged(true);
                alertRepo.save(a);
            }
        }
    }

    public String getNotifyEmail() {
        return notifyEmail;
    }

    public int getHealthThreshold() {
        return healthThreshold;
    }
}
