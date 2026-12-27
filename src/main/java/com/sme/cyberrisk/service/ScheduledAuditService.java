package com.sme.cyberrisk.service;

import com.sme.cyberrisk.model.ScanResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

@Service
public class ScheduledAuditService {

    private static final Logger log = LoggerFactory.getLogger(ScheduledAuditService.class);

    private final AssetService assetService;
    private final PostureMonitorService postureMonitorService;

    @Value("${sme.scheduler.enabled:true}")
    private boolean schedulerEnabled = true;

    @Value("${sme.scheduler.cron:0 0 2 * * ?}")
    private String cronExpression = "0 0 2 * * ?";

    private LocalDateTime lastScheduledRun;
    private int lastRunAssetCount;

    public record SchedulerStatus(boolean enabled, String cronExpression, LocalDateTime lastRun, int lastRunAssetCount) {}

    public ScheduledAuditService(AssetService assetService, PostureMonitorService postureMonitorService) {
        this.assetService = assetService;
        this.postureMonitorService = postureMonitorService;
    }

    /**
     * Automated continuous security monitoring job powered by Spring @Scheduled.
     * Runs nightly at 02:00 AM by default (configurable via sme.scheduler.cron).
     */
    @Scheduled(cron = "${sme.scheduler.cron:0 0 2 * * ?}")
    public void runScheduledAudit() {
        if (!schedulerEnabled) {
            log.debug("Scheduled security audit skipped (sme.scheduler.enabled=false).");
            return;
        }
        executeBatchAudit("SCHEDULED");
    }

    public List<ScanResult> executeBatchAudit(String triggerSource) {
        log.info("Starting {} company-wide security audit across all active SME assets...", triggerSource);
        List<ScanResult> results = assetService.runAllScans();
        this.lastScheduledRun = LocalDateTime.now();
        this.lastRunAssetCount = results.size();
        postureMonitorService.recordSnapshot(triggerSource);
        log.info("Completed {} security audit for {} assets; posture snapshot recorded.", triggerSource, results.size());
        return results;
    }

    public SchedulerStatus getStatus() {
        return new SchedulerStatus(schedulerEnabled, cronExpression, lastScheduledRun, lastRunAssetCount);
    }

    public void setSchedulerEnabled(boolean enabled) {
        this.schedulerEnabled = enabled;
    }
}
