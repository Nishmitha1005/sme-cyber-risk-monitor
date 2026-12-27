package com.sme.cyberrisk.controller;

import com.sme.cyberrisk.model.Asset;
import com.sme.cyberrisk.model.AssetType;
import com.sme.cyberrisk.model.Criticality;
import com.sme.cyberrisk.model.PostureSnapshot;
import com.sme.cyberrisk.service.*;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

import java.time.format.DateTimeFormatter;
import java.util.List;

@Controller
public class DashboardController {

    private final ReportService reportService;
    private final AssetService assetService;
    private final ComplianceService complianceService;
    private final PostureMonitorService postureMonitorService;
    private final ScheduledAuditService scheduledAuditService;
    private final NvdThreatIntelService nvdThreatIntelService;

    public DashboardController(
        ReportService reportService,
        AssetService assetService,
        ComplianceService complianceService,
        PostureMonitorService postureMonitorService,
        ScheduledAuditService scheduledAuditService,
        NvdThreatIntelService nvdThreatIntelService
    ) {
        this.reportService = reportService;
        this.assetService = assetService;
        this.complianceService = complianceService;
        this.postureMonitorService = postureMonitorService;
        this.scheduledAuditService = scheduledAuditService;
        this.nvdThreatIntelService = nvdThreatIntelService;
    }

    @GetMapping({"/", "/dashboard"})
    public String dashboard(Model model) {
        ReportService.ExecutiveDashboardStats stats = reportService.getDashboardStats();
        List<PostureSnapshot> snapshots = postureMonitorService.getTrendSnapshots();

        DateTimeFormatter fmt = DateTimeFormatter.ofPattern("MMM dd");
        List<String> trendLabels = snapshots.stream()
            .map(s -> s.getRecordedAt().format(fmt))
            .toList();
        List<Integer> trendHealthScores = snapshots.stream()
            .map(PostureSnapshot::getCompanyHealthScore)
            .toList();
        List<Integer> trendComplianceScores = snapshots.stream()
            .map(PostureSnapshot::getComplianceScore)
            .toList();

        model.addAttribute("stats", stats);
        model.addAttribute("assets", assetService.getAllAssets());
        model.addAttribute("compliance", complianceService.getSummary());
        model.addAttribute("newAsset", new Asset("", "", AssetType.DOMAIN, Criticality.MEDIUM, "IT", ""));
        model.addAttribute("assetTypes", AssetType.values());
        model.addAttribute("criticalities", Criticality.values());

        // Phase-2 Trendlines, Scheduler & NVD Intel metadata
        model.addAttribute("trendLabels", trendLabels);
        model.addAttribute("trendHealthScores", trendHealthScores);
        model.addAttribute("trendComplianceScores", trendComplianceScores);
        model.addAttribute("schedulerStatus", scheduledAuditService.getStatus());
        model.addAttribute("totalCachedCves", nvdThreatIntelService.getTotalCachedCves());
        model.addAttribute("liveNvdCves", nvdThreatIntelService.getLiveSyncedCveCount());
        return "dashboard";
    }
}
