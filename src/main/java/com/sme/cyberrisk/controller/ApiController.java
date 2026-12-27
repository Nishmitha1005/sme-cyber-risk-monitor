package com.sme.cyberrisk.controller;

import com.sme.cyberrisk.model.Asset;
import com.sme.cyberrisk.model.PostureSnapshot;
import com.sme.cyberrisk.model.ScanResult;
import com.sme.cyberrisk.model.SecurityAlert;
import com.sme.cyberrisk.service.*;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1")
public class ApiController {

    private final ReportService reportService;
    private final AssetService assetService;
    private final ComplianceService complianceService;
    private final PostureMonitorService postureMonitorService;
    private final NvdThreatIntelService nvdThreatIntelService;
    private final ScheduledAuditService scheduledAuditService;

    public ApiController(
        ReportService reportService,
        AssetService assetService,
        ComplianceService complianceService,
        PostureMonitorService postureMonitorService,
        NvdThreatIntelService nvdThreatIntelService,
        ScheduledAuditService scheduledAuditService
    ) {
        this.reportService = reportService;
        this.assetService = assetService;
        this.complianceService = complianceService;
        this.postureMonitorService = postureMonitorService;
        this.nvdThreatIntelService = nvdThreatIntelService;
        this.scheduledAuditService = scheduledAuditService;
    }

    @GetMapping("/stats")
    public ResponseEntity<ReportService.ExecutiveDashboardStats> getStats() {
        return ResponseEntity.ok(reportService.getDashboardStats());
    }

    @GetMapping("/assets")
    public ResponseEntity<List<Asset>> getAssets() {
        return ResponseEntity.ok(assetService.getAllAssets());
    }

    @PostMapping("/scan/{assetId}")
    public ResponseEntity<ScanResult> runScan(@PathVariable Long assetId) {
        return ResponseEntity.ok(assetService.runScanOnAsset(assetId));
    }

    @GetMapping("/compliance")
    public ResponseEntity<ComplianceService.ComplianceSummary> getCompliance() {
        return ResponseEntity.ok(complianceService.getSummary());
    }

    @GetMapping("/trends")
    public ResponseEntity<List<PostureSnapshot>> getTrends() {
        return ResponseEntity.ok(postureMonitorService.getTrendSnapshots());
    }

    @GetMapping("/alerts")
    public ResponseEntity<List<SecurityAlert>> getAlerts() {
        return ResponseEntity.ok(postureMonitorService.getRecentAlerts());
    }

    @GetMapping("/scheduler/status")
    public ResponseEntity<ScheduledAuditService.SchedulerStatus> getSchedulerStatus() {
        return ResponseEntity.ok(scheduledAuditService.getStatus());
    }

    @PostMapping("/nvd/sync")
    public ResponseEntity<NvdThreatIntelService.SyncResult> syncNvd(@RequestParam(defaultValue = "Apache") String keyword) {
        return ResponseEntity.ok(nvdThreatIntelService.syncKeyword(keyword, true));
    }
}
